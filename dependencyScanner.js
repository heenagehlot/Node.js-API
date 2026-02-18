/**
 * Dependency Vulnerability Scanner
 * Scans npm dependencies for known vulnerabilities based on CVSS scores
 */
function scanDependencies(packageData) {
    let vulnerabilities = [];

    packageData.forEach(dep => {
        if (dep.cvss >= 7.0) {
            vulnerabilities.push(dep);
        }
    });

    return vulnerabilities;
}

module.exports = scanDependencies;
