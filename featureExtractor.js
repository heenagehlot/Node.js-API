const crypto = require('crypto');

/**
 * Calculate Query Complexity Score (QCS)
 * Measures the complexity of a SQL query based on keywords and special characters
 */
function calculateQCS(query) {
    const sqlKeywords = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'UNION', 'OR', 'AND', 'WHERE'];
    let keywordCount = 0;

    sqlKeywords.forEach(k => {
        const regex = new RegExp(k, 'gi');
        const matches = query.match(regex);
        if (matches) keywordCount += matches.length;
    });

    const specialChars = (query.match(/['";=()\-]/g) || []).length;
    const totalLength = query.length;

    return (keywordCount + specialChars) / totalLength;
}

/**
 * Calculate Payload Entropy
 * Measures the randomness/information density of a payload
 */
function calculateEntropy(payload) {
    const len = payload.length;
    const freq = {};
    for (let char of payload) {
        freq[char] = (freq[char] || 0) + 1;
    }

    let entropy = 0;
    for (let char in freq) {
        const p = freq[char] / len;
        entropy -= p * Math.log2(p);
    }

    return entropy;
}

/**
 * Calculate Weighted Dependency Risk (WDR)
 * Combines CVSS scores with dependency depth
 */
function calculateWDR(dependencies) {
    let risk = 0;
    dependencies.forEach(dep => {
        risk += dep.cvss * dep.depth;
    });
    return risk;
}

module.exports = { calculateQCS, calculateEntropy, calculateWDR };
