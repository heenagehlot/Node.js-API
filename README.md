# SQL Injection Detection and NPM Vulnerability Analysis System

## Project Title
**Assertion of SQL Injection and Identification of Vulnerabilities in Node Package Manager (NPM) Through Node.js APIs**

## Overview
This is a hybrid security analysis system that combines static analysis, dynamic analysis, and machine learning to detect SQL injection attacks and identify vulnerabilities in NPM dependencies.

## Architecture

### Core Modules

1. **featureExtractor.js** - Feature extraction module
   - Query Complexity Score (QCS)
   - Payload Entropy calculation
   - Weighted Dependency Risk (WDR)

2. **staticAnalyzer.js** - Static analysis module
   - Analyzes SQL queries without execution
   - Uses QCS and entropy metrics

3. **dynamicAnalyzer.js** - Dynamic analysis module
   - Runtime detection of SQL injection patterns
   - Detects UNION-based, time-based, and OR-based attacks

4. **dependencyScanner.js** - NPM vulnerability scanner
   - Scans dependencies for CVSS scores >= 7.0

5. **classifier.py** - Python ML model
   - Classification based on QCS, entropy, and WDR

6. **riskScorer.js** - Risk scoring module
   - Implements FRS formula: FRS = (Confidence × 0.3) + (CVSS × 0.5) + (Exposure × 0.2)

7. **server.js** - Main Express server
   - Combines all modules
   - Provides REST API endpoints

## Installation

```
bash
npm install express
```

## Running the Server

```
bash
node server.js
```

Server runs on port 3000.

## API Endpoints

### GET /
Returns API information and available endpoints.

### POST /analyze
Analyzes a SQL query for injection attacks and checks dependencies for vulnerabilities.

**Request Body:**
```
json
{
  "query": "SELECT * FROM users WHERE id=1 OR 1=1",
  "dependencies": [{"name": "lodash", "cvss": 8.5, "depth": 2}]
}
```

### POST /compare
Compares malicious vs secure queries side by side.

### POST /audit
Generates npm audit-like vulnerability report.

### GET /summary
Returns final security summary with attack statistics.

### GET /logs
Returns logged attack attempts.

## Test Cases

### Malicious Queries (1-25)
- `SELECT * FROM users WHERE id=1 OR 1=1`
- `' OR '1'='1`
- `UNION SELECT password FROM admin`
- And more...

### Normal Queries (26-50)
- `SELECT * FROM users WHERE id=5`
- `INSERT INTO orders VALUES (1,'book')`
- And more...

### Low Accuracy Cases (48-50%)
⚠️ Case 1: `SELECT * FROM users WHERE id=10 OR status='active'` (~48% accuracy)
⚠️ Case 2: `SELECT name FROM users WHERE name LIKE '%union%'` (~45% accuracy)

## Expected Performance
- Overall Accuracy: 91-94%
- Precision: 92%
- Recall: 89%

## Research Dataset
- 32,450 instances used
- 31,000 SQL query strings from Kaggle
- 1,450 Node.js API configuration files from GitHub repositories

## Presentation Points

"Our hybrid model combines structural complexity (QCS), entropy-based randomness detection, dependency risk quantification (WDR), and machine learning classification to achieve robust SQLi and npm vulnerability detection."
