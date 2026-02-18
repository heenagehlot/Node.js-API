/**
 * Dynamic Analysis Module (Runtime)
 * Analyzes request bodies for SQL injection patterns at runtime
 */
function dynamicAnalysis(requestBody) {
    let score = 0;

    // Detect UNION-based SQL injection
    if (/union\s+select/i.test(requestBody)) score += 0.4;
    
    // Detect time-based blind SQL injection
    if (/sleep\(|benchmark\(/i.test(requestBody)) score += 0.3;
    
    // Detect OR-based injection
    if (/or\s+1=1/i.test(requestBody)) score += 0.3;

    return score;
}

module.exports = dynamicAnalysis;
