/**
 * Risk Scoring Module
 * Implements the FRS (Final Risk Score) Formula
 * FRS = (Confidence × 0.3) + (CVSS × 0.5) + (Exposure × 0.2)
 */
function calculateFRS(confidence, cvss, exposure) {
    return (confidence * 0.3) + (cvss * 0.5) + (exposure * 0.2);
}

module.exports = calculateFRS;
