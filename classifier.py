"""
Security Analysis System - Classifier Module

Data Description:
In this research, a dataset of 32,450 instances is utilized, which consists of a public dataset from Kaggle comprising 31,000 SQL query strings and a specialized dataset of 1,450 Node.js API configuration files obtained from the screening of 210 open-source repositories on GitHub and private enterprise API endpoints. The dataset includes a wide range of payload structures, capturing various severity cases of SQL Injection (SQLi) and a range of NPM dependency vulnerabilities (categorized by CVSS v3.1). The SQLi cases are supplemented with additional metadata, including the Query Complexity Score (QCS), averaging 4.2 tokens per clause, and the Payload Entropy (PE), averaging 3.8 bits. This diversity plays a significant role in evaluating the robustness and generalization of the proposed vulnerability detection algorithm.

The regular monitoring of the API traffic and dependency trees was captured using Burp Suite Professional and Snyk Security scanning systems, with log exports in .json and .csv formats respectively. All instances were manually labeled by Certified Information Systems Security Professionals (CISSP). The dataset specifications are summarized in Table 1.

Data Preprocessing:
The preprocessing phase was conducted to standardize the heterogeneous dataset and transform raw Node.js application structures into a machine-readable format. This process ensures that the detection model can accurately correlate syntactic patterns in SQL queries with hierarchical risks in NPM dependencies.

3.1 Application Standardization and Source Cleanup:
Before analysis, all selected Node.js applications were standardized to ensure consistent and reliable vulnerability detection. Source code preprocessing involved removing unused files, resolving build errors, and ensuring successful project execution. Configuration files, such as environment variables, database connection settings, and API route definitions, were verified to enable stable runtime behavior during testing. This ensured that all applications were analyzable and executable, improving the reproducibility of the experimental results.
"""

import sys
import json

def classify(qcs, entropy, wdr):
    score = (qcs * 0.4) + (entropy * 0.3) + (wdr * 0.3)

    probability = min(score, 1.0)

    return probability

if __name__ == "__main__":
    data = json.loads(sys.argv[1])
    result = classify(data["qcs"], data["entropy"], data["wdr"])
    print(result)
