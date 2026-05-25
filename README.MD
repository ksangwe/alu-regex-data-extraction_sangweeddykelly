# Regex Data Extraction & Secure Validation Project

## Overview
This project processes raw text data from an external source and extracts structured information using Regular Expressions (Regex). It also includes basic security validation to ensure unsafe or malformed data is ignored.

The system extracts:
- Email addresses (ALU-specific validation)
- URLs
- Phone numbers
- Credit card numbers (masked for security)



## Project Structure

alu-regex-data-extraction/
│
├── input/
│   └── raw-text.txt
│
├── src/
│   └── main.py
│
├── output/
│   └── sample-output.json
│
└── README.md



##  How to Run the Project

1. Make sure Python is installed
2. Open terminal in project folder
3. Run:

```bash
python src/main.py