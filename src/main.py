import re
import json
import os


def sanitise(text):
    """
    Remove characters and sequences that could cause harm if echoed.
    - Strips HTML/script tags so injected markup is never reflected.
    - Removes SQL comment markers (--) that indicate injection attempts.
    - Removes null bytes which can confuse parsers.
    Returns a plain-text safe version of the input for display purposes only.
    """
    text = re.sub(r'<[^>]+>', '', text)          # strip all HTML tags
    text = re.sub(r'--+', '', text)              # strip SQL comment sequences
    text = text.replace('\x00', '')              # remove null bytes
    return text.strip()


def is_hostile(value):
    """
    Detect common hostile patterns:
      - SQL injection  : keywords like DROP, SELECT, INSERT, DELETE, quotes
      - XSS attempts   : <script>, event handlers (onerror=, onclick=, etc.)
      - JS protocol    : javascript: URIs used to run arbitrary code
      - Path traversal : ../ sequences
      - Null bytes     : used to truncate strings in some parsers
    """
    hostile_patterns = [
        r'(?i)<script',                   
        r'(?i)on\w+\s*=',                
        r'(?i)javascript\s*:',           
        r'(?i)(drop|select|insert|delete|update|union)\s+\w+',  
        r"'[^']*--",                      
        r'\.\./|\.\.\\',                 
        r'\x00',                          
    ]
    for pattern in hostile_patterns:
        if re.search(pattern, value):
            return True
    return False



def mask_email(email):
    """
    Hide the local part of an email address.
    Example: amara.diallo@alueducation.com  ->  ****@alueducation.com
    """
    parts = email.split('@')
    if len(parts) == 2:
        return '****@' + parts[1]
    return '****'


def mask_cc(number):
    """
    Mask a credit card number, showing only the last 4 digits.
    The mask length matches the real digit count so a 15-digit Amex
    is not misrepresented as a 16-digit card.
    Example: 4111 1111 1111 1111 -> ************1111
             3782 822463 10005   -> ***********0005
    """
    digits = re.sub(r'\D', '', number)
    if len(digits) >= 4:
        return '*' * (len(digits) - 4) + digits[-4:]
    return '****'


# REGEX PATTERN: EMAIL ADDRESSES


EMAIL_PATTERN = re.compile(
    r'\b'
    r'[a-zA-Z0-9][a-zA-Z0-9._%+\-]*'   # local part (must start with alnum)
    r'@'
    r'[a-zA-Z0-9.\-]+'                  # domain
    r'\.'
    r'[a-zA-Z]{2,6}'                    # top-level domain
    r'\b'
)


ALU_DOMAINS = {
    'staff':   re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._%+\-]*@alueducation\.com$'),
    'alumni':  re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._%+\-]*@alumni\.alueducation\.com$'),
    'si':      re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._%+\-]*@si\.alueducation\.com$'),
}


def classify_email(email):
    """
    Classify an email as ALU staff, ALU alumni, ALU SI, or external.
    Returns a string label.
    """
    for label, pattern in ALU_DOMAINS.items():
        if pattern.match(email):
            return 'alu_' + label
    return 'external'


def extract_emails(text):
    """
    Find all email-like strings, reject hostile ones, classify the rest.
    """
    results = []
    raw_matches = EMAIL_PATTERN.findall(text)
    for match in raw_matches:
        match = match.strip()

       
        if is_hostile(match):
            continue

       
        local = match.split('@')[0]
        if not re.match(r'^[a-zA-Z0-9]', local):
            continue

        results.append({
            'masked_value': mask_email(match),
            'category': classify_email(match),
        })

    return results



# REGEX PATTERN: CREDIT CARD NUMBERS

CC_PATTERN = re.compile(
    r'\b'
    r'(?:'
    r'4[0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{1,4}'  
    r'|5[1-5][0-9]{2}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}'  
    r'|3[47][0-9]{2}[\s\-]?[0-9]{6}[\s\-]?[0-9]{5}'                
    r'|6011[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}'          
    r')'
    r'\b'
)

INVALID_CC_VALUES = {
    '0000000000000000',
    '1234567890123456',
    '1111222233334444',
}


def luhn_check(number):
    """
    Validate a card number using the Luhn algorithm.
    Real card numbers satisfy this checksum. Random digit sequences usually do not.
    Steps:
      1. Double every second digit from the right.
      2. If doubling produces a number > 9, subtract 9.
      3. Sum all digits. Valid if total % 10 == 0.
    """
    digits = [int(d) for d in re.sub(r'\D', '', number)]
    digits.reverse()
    total = 0
    for i, d in enumerate(digits):
        if i % 2 == 1:         
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def extract_credit_cards(text):
    """
    Find all credit-card-like strings, apply format + Luhn validation,
    mask the output, and discard hostile or obviously fake values.
    """
    results = []
    raw_matches = CC_PATTERN.findall(text)
    for match in raw_matches:
        match = match.strip()

        
        if is_hostile(match):
            continue

        digits_only = re.sub(r'\D', '', match)

        
        if digits_only in INVALID_CC_VALUES:
            continue


        if len(set(digits_only)) == 1:
            continue

        if not luhn_check(digits_only):
            continue

        # Determine card network from BIN
        if digits_only[0] == '4':
            network = 'Visa'
        elif digits_only[:2] in ('51', '52', '53', '54', '55'):
            network = 'Mastercard'
        elif digits_only[:2] in ('34', '37'):
            network = 'Amex'
        elif digits_only[:4] == '6011':
            network = 'Discover'
        else:
            network = 'Unknown'

        results.append({
            'masked_value': mask_cc(match),
            'network': network,
            'luhn_valid': True,
        })

    return results



# REGEX PATTERN: URLs

URL_PATTERN = re.compile(
    r'https?://'                         
    r'(?:[a-zA-Z0-9\-]+\.)*'            
    r'[a-zA-Z0-9\-]+'                  
    r'\.[a-zA-Z]{2,}'                   
    r'(?:/[^\s<>"\']*)?'              
)


SUSPICIOUS_URL_PATTERNS = [
    re.compile(r'(?i)javascript\s*:'),          
    re.compile(r'(?i)<script'),                  
    re.compile(r'(?i)(login|bank|secure|verify).*\.(ru|cn|xyz|tk|pw)'),  
    re.compile(r'steal|hack|phish|evil|malware', re.IGNORECASE),         
]


def is_suspicious_url(url):
    """Return True if the URL matches any known suspicious pattern."""
    for pattern in SUSPICIOUS_URL_PATTERNS:
        if pattern.search(url):
            return True
    return False


def extract_urls(text):
    """
    Extract valid HTTP/HTTPS URLs, flag suspicious ones rather than
    silently dropping them — so the output is auditable.
    """
    results = []
    raw_matches = URL_PATTERN.findall(text)
    for match in raw_matches:
        match = match.strip().rstrip(')')

        if is_hostile(match):
            continue

        suspicious = is_suspicious_url(match)
        results.append({
            'value': match,
            'suspicious': suspicious,
        })

    return results



# REGEX PATTERN: PHONE NUMBERS

PHONE_PATTERN = re.compile(
    r'(?:'
    r'\+\d{1,3}[\s\-]?'           
    r'(?:\(?\d{1,4}\)?[\s\-]?)'   
    r'(?:\d[\s\-]?){5,12}'        
    r'|'
    r'\(\d{3}\)[\s\-]?\d{3}[\s\-]?\d{4}'  
    r'|'
    r'0\d{2,3}[\s\-]?\d{3}[\s\-]?\d{3,4}' 
    r')'
)


def looks_like_phone(raw):
    """
    Secondary check: ensure the matched string contains enough real digits
    and does not contain letters (other than the leading + prefix).
    """
    digits = re.sub(r'\D', '', raw)
    if len(digits) < 7:
        return False
    
    cleaned = raw.lstrip('+')
    if re.search(r'[a-zA-Z]', cleaned):
        return False
   
    if len(set(digits)) <= 1:
        return False
    return True


def extract_phones(text):
    """
    Extract phone numbers, apply secondary validation, return clean list.
    """
    results = []
    seen = set()   
    raw_matches = PHONE_PATTERN.findall(text)
    for match in raw_matches:
        match = match.strip()

        if is_hostile(match):
            continue

        if not looks_like_phone(match):
            continue

        
        normalised = ('+' if match.startswith('+') else '') + re.sub(r'\D', '', match)
        if normalised in seen:
            continue
        seen.add(normalised)

        results.append({'value': match})

    return results



# MAIN: read input, run all extractors, write JSON output

def main():
    # Build paths relative to this script's location
    base_dir  = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    input_file  = os.path.join(base_dir, 'input', 'raw-text.txt')
    output_file = os.path.join(base_dir, 'output', 'sample-output.json')


    with open(input_file, 'r', encoding='utf-8') as f:
        raw_text = f.read()

    
  
    if len(raw_text) > 500_000:
        print('[SECURITY] Input file exceeds 500 KB — aborting.')
        return

    print('[INFO] Extracting data from input file...')

    # Defensive step: strip injected markup, SQL comment markers and null
    # bytes before any extraction runs. The raw file is never trusted.
    safe_text = sanitise(raw_text)

    results = {
        'emails':        extract_emails(safe_text),
        'credit_cards':  extract_credit_cards(safe_text),
        'urls':          extract_urls(safe_text),
        'phone_numbers': extract_phones(safe_text),
    }

    # Summary counts
    summary = {
        'emails_found':       len(results['emails']),
        'credit_cards_found': len(results['credit_cards']),
        'urls_found':         len(results['urls']),
        'phones_found':       len(results['phone_numbers']),
        'suspicious_urls':    sum(1 for u in results['urls'] if u['suspicious']),
    }

    output = {
        'summary': summary,
        'results': results,
    }

    # Write JSON output
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(output, f, indent=2)

    print('[INFO] Done. Results written to output/sample-output.json')
    print('[SUMMARY]', json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()