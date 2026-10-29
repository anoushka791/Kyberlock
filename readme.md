# PQC-Tool: Post-Quantum Cryptography File Encryption

A command-line tool for file encryption using both traditional and post-quantum cryptographic algorithms. This tool implements hybrid encryption combining Key Encapsulation Mechanisms (KEM) with AES-256-GCM for secure and efficient file protection.
## Features
-   **Hybrid Encryption**: Combines public-key cryptography with symmetric encryption for optimal security and performance
-   **Post-Quantum Security**: Supports Kyber algorithms for quantum-resistant encryption
-   **Traditional Cryptography**: Includes ECC-based encryption for compatibility
-   **Large File Support**: Streaming encryption/decryption for files of any size (tested up to 1GB)
-   **Performance Benchmarking**: Built-in benchmarking tools for algorithm comparison
-   **Authenticated Encryption**: Uses AES-256-GCM to prevent tampering
-   **Progress Indicators**: Visual feedback for large file operations
   
## Supported Algorithms

### Post-Quantum (Quantum-Resistant)

-   **Kyber-512** (`kyber512`): Fast, smaller keys, NIST security level 1
-   **Kyber-768** (`kyber768`): Balanced security/performance, NIST security level 3
-   **Kyber-1024** (`kyber1024`): Maximum security, NIST security level 5

### Traditional (Quantum-Vulnerable)
-   **ECC-P256** (`ecc-p256`): 256-bit elliptic curve (secp256r1)
-   **ECC-P384** (`ecc-p384`): 384-bit elliptic curve (secp384r1)
    

## Prerequisites

### Dependencies
-   **OpenSSL 3.0+**: For symmetric encryption and traditional cryptography
-   **OpenQuantumSafe (liboqs)**: For post-quantum algorithms (minimum version 0.8.0)
-   **argtable2**: For command-line argument parsing
-   **C++17** compatible compiler: GCC 7+ or Clang 5+
-   **CMake 3.10+**: For building the project 

### System Requirements
-   **Operating System**: Ubuntu 20.04/22.04 LTS (tested)
-   **Memory**: Minimum 2GB RAM for large file operations
-   **Storage**: Sufficient space for temporary files during benchmarking

## Installation

### 1. Install Dependencies (Ubuntu/Debian)

### Installation Instructions (Ubuntu/Debian)

```bash
# Update package list
sudo apt update

# Install OpenSSL development libraries
sudo apt install libssl-dev

# Install argtable2
sudo apt install libargtable2-dev

# Install liboqs (OpenQuantumSafe)
sudo apt install liboqs-dev
```


## 2. Build the Project

 Extract the project zip file 
unzip Anoushka_chakrabarty_fortytwo.zip 
```bash
cd Anoushka_chakrabarty_fortytwo
   
# Navigate to the build directory (already created) 
cd build   

# Configure with CMake 
cmake ..   

# Build the project 
make   

# The executable will be available as ./pqc-tool
``` 

## 3. Verify Installation

```bash

./pqc-tool keygen --algorithm ecc-p256 --output test 
./pqc-tool encrypt --input ../README.md --output test.pqc --pubkey test.pub --algorithm ecc-p256 
./pqc-tool decrypt --input test.pqc --output decrypted.md --privkey test.priv --algorithm ecc-p256
```

## Usage

### File Extensions
-   **Public Keys**: `.pub`
-   **Private Keys**: `.priv`
-   **Encrypted Files**: `.pqc`
    

### Key Generation

Generate a public/private key pair for encryption:
```bash
./pqc-tool keygen --algorithm <algorithm> --output <keyname>
```
-  **Accepted input values (case-sensitive)**: `kyber512`, `kyber768`, `kyber1024`, `ecc-p256`, `ecc-p384`
**Examples:**
```bash
./pqc-tool keygen --algorithm ecc-p256 --output firstkey 
# Creates: firstkey.pub (91 bytes), firstkey.priv (121 bytes)   ./pqc-tool keygen --algorithm kyber1024 --output pqkey # Creates: pqkey.pub (1568 bytes), pqkey.priv (3168 bytes)
```

### File Encryption
Encrypt a file using a public key:
```bash
./pqc-tool encrypt --input <file> --output <encrypted_file> --pubkey <public_key> --algorithm <algorithm>
```
**Notes:**

-   The output file must have a `.pqc` extension.
-   The public key file must have a `.pub` extension.
-   The input file must be present in the build directory
-   Supported algorithm values (case-sensitive): `kyber512`, `kyber768`, `kyber1024`, `ecc-p256`, `ecc-p384`.

**Example:**
```bash
./pqc-tool encrypt --input test.pdf --output document.pqc --pubkey firstkey.pub --algorithm ecc-p256 
# Output: File Encrypted Successfully (0.2072 MB + 0.0273 kb overhead) 
# Encryption Time: 26.5325 ms
``` 
### File Decryption
Decrypt an encrypted file using the corresponding private key:
```bash
./pqc-tool decrypt --input <encrypted_file> --output <decrypted_file> --privkey <private_key> --algorithm <algorithm>` 
```
**Notes:**
-   The input file must have a `.pqc` extension.
-   The private key file must have a `.priv` extension.
**Example:**
```bash
./pqc-tool decrypt --input document.pqc --output decrypted.pdf --privkey firstkey.priv --algorithm ecc-p256 
# Output: File Decrypted Successfully 
# Decryption Time: 27.6452 ms
```
### Performance Benchmarking
Compare algorithms across different file sizes:
```bash
./pqc-tool benchmark --algorithms <algo1,algo2,...> --file-sizes <size1,size2,...> --iterations <n>`
```
**Example:**
```bash
./pqc-tool benchmark --algorithms kyber512,kyber768,kyber1024,ecc-p256,ecc-p384 --file-sizes 1kb,1mb,5mb,100mb,500mb,1gb --iterations 100`
```
## Architecture

The tool implements a **hybrid cryptosystem**:
-   **Key Encapsulation**: Uses Kyber KEM or ECDH to establish a shared secret 
-   **Key Derivation**: Derives AES-256 key from shared secret using HKDF-SHA256
-   **Symmetric Encryption**: Encrypts file data with AES-256-GCM
-   **Metadata Storage**: Saves encapsulated key material for decryption
  
## Core Components
1.  **Cryptographic Engine (crypto.cpp)**
    -   Hybrid Encryption: Combines public-key and symmetric cryptography
    -   Streaming Operations: Handles large files with 4KB chunks
    -   Key Derivation: HKDF-SHA256 for secure key expansion
    -   Algorithm Support: Kyber KEM and ECDH key exchange
2.  **CLI Interface (cli_handler.cpp)**
    -   Command Parsing: Uses argtable2 for robust argument handling
    -   Input Validation: File extension and existence checks
    -   Error Handling: Comprehensive error messages and validation
3.  **File Format**
    -   Encrypted files use the following format:
        `[IV (12 bytes)] + [Encrypted Data] + [Authentication Tag (16 bytes)]` 
    -   Additional key material stored in `aes_ciphertext.bin`
        
## Important Notes
-   **Command Line Arguments**
    -   Spaces in filenames may cause parsing issues with argtable2; use quotes 
    -   Algorithm names are **case-sensitive**     
-   **Performance**
    -   Large files (>100MB) may use significant memory
    -   Progress bars for long operations
    -   Temporary files during benchmarking
-   **Troubleshooting**
    -   "Invalid Algorithm" Error: Use exactly `kyber512`, `kyber768`, `kyber1024`, `ecc-p256`, or `ecc-p384`
    -   "File not found" Error: Check file existence, path, and extension
    -   Build Errors: Verify all dependencies and compiler support
    -   Memory Issues: For large files (>500MB), ensure ample RAM, close others, or use smaller size

## Technical Implementation Details
-   **Algorithm Mapping**
    -   `algo_id 0`: Kyber-512
    -   `algo_id 1`: Kyber-768
    -   `algo_id 2`: Kyber-1024
    -   `algo_id 3`: ECC P-256
    -   `algo_id 4`: ECC P-384
-   **Memory Management**
    -   Proper OpenSSL & OQS context cleanup
-   **Error Handling**
    -   Comprehensive error checks
    -   Informative error messages
    -   Prevents crashes from invalid input
-   **Dependencies Attribution**
    -   **OpenQuantumSafe**: PQC algorithms
    -   **OpenSSL**: Traditional crypto & AES
    -   **argtable2**: Command-line parsing
    

### Author  
Anoushka Chakrabarty 
July 2025
