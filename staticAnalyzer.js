const { calculateQCS, calculateEntropy } = require('./featureExtractor');

/**
 * Static Analysis Module
 * Analyzes SQL queries for potential injection patterns without executing them
 */
function staticAnalysis(query) {
    const qcs = calculateQCS(query);
    const entropy = calculateEntropy(query);

    let maliciousScore = 0;

    // High QCS indicates complex query with many keywords
    if (qcs > 0.25) maliciousScore += 0.4;
    
    // High entropy suggests obfuscated/packed payload
    if (entropy > 3.5) maliciousScore += 0.3;
    
    // Check for common SQL injection patterns
    if (/('|--|#|\/\*)/.test(query)) maliciousScore += 0.3;

    return {
        qcs,
        entropy,
        probability: maliciousScore
    };
}

module.exports = staticAnalysis;
