# Regex Data Extraction & Secure Validation

Extracts structured data from raw, production-style text using regular
expressions, with validation and defensive handling of untrusted input.

## What it extracts

| Data type | Notes |
|---|---|
| Email addresses | Classified as ALU staff, alumni, SI, or external |
| Credit card numbers | Luhn-validated, network identified, masked in output |
| URLs | Suspicious URLs flagged rather than silently dropped |
| Phone numbers | International and local formats, de-duplicated |

## How to run

Requires Python 3. No third-party packages. Run:

    python src/main.py

Reads `input/raw-text.txt` and writes `output/sample-output.json`.
A summary is printed to the console. The script builds its paths from
its own location, so it runs correctly from any working directory.

## Project structure

    alu-regex-data-extraction_sangweeddykelly/
        input/
            raw-text.txt
        src/
            main.py
        output/
            sample-output.json
        README.md

## Regex patterns

**Email** — requires the local part to begin with an alphanumeric
character, then allows dots, underscores, percent, plus and hyphen.
The domain permits subdomains, and the TLD is limited to 2–6 letters.

**ALU validation** — three anchored patterns match `@alueducation.com`,
`@alumni.alueducation.com` and `@si.alueducation.com` exactly. Anchoring
with `^` and `$` prevents a lookalike domain such as
`internal.alueducation.com` from being accepted as official.

**Credit card** — a non-capturing alternation covering Visa (`4`),
Mastercard (`51`–`55`), Amex (`34`/`37`) and Discover (`6011`), each
tolerating spaces or hyphens between digit groups.

**URL** — matches `http`/`https` schemes with optional subdomains and
an optional path, stopping at whitespace, angle brackets or quotes.

**Phone** — three alternatives covering international `+` prefixes,
US-style `(555) 123-4567`, and local numbers beginning with `0`.

## Security considerations

Input is never assumed to be trustworthy. Four defences are applied:

1. **Sanitising** — HTML and script tags, SQL comment markers and null
   bytes are stripped from the raw text before any extraction runs.
2. **Hostile-pattern rejection** — each individual match is checked
   against patterns for XSS, SQL injection, `javascript:` URIs and path
   traversal, and discarded if any matches.
3. **Semantic validation** — credit cards must pass the Luhn checksum
   and are rejected if they appear in a known-invalid list or consist of
   a single repeated digit. Phone numbers must contain enough real
   digits and no letters.
4. **Masking** — email local parts are replaced with `****`, and credit
   card numbers show only their last four digits. The mask length
   matches the real digit count, so a 15-digit Amex is not
   misrepresented as 16 digits. Sensitive values never appear in full in
   the output file or console.

A size limit aborts processing if the input file exceeds 500 KB.

### Example

The input contains `4111111111111111<script>stealCC()</script>`.
Sanitising removes the tags, and the residual text breaks the word
boundary the card pattern requires, so the number is never extracted —
the injection is neutralised at two independent layers.