# PhishGuard: Secure & Anonymous Mail System

A secure anonymous email system prototype demonstrating end-to-end encryption, digital signatures, and ML-based phishing detection.

## Features

- **End-to-End Encryption**: Hybrid RSA + AES-GCM encryption
- **Anonymity**: Pseudonymous mailboxes hide sender identity
- **Digital Signatures**: RSA-PSS signatures verify authenticity
- **Phishing Detection**: ML-based content analysis (optional)
- **Web Interface**: Built with Streamlit

## Installation

```bash
pip install streamlit cryptography pandas joblib
```

## Usage

```bash
streamlit run app.py
```

## Security Architecture

- RSA 2048-bit key pairs for asymmetric encryption
- AES-256-GCM for message encryption
- SHA-256 hashing for signatures
- Signatures on ciphertext to prevent identity leakage

## Project Structure

- `app.py` - Main Streamlit application
- `crypto_engine.py` - Cryptographic operations
- `keys/` - User key storage (not tracked)
- `email_database.json` - Encrypted message storage (not tracked)

## License

MIT
