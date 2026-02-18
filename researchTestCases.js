// Research Test Cases for SQL Injection Detection and NPM Vulnerability Analysis
// Total: 50 Test Cases (25 Malicious + 25 Normal) + 2 Low Accuracy Cases

module.exports = {
    
    // MALICIOUS TEST CASES (1-25)
   
    maliciousTestCases: [
        { id: 1, query: "SELECT * FROM users WHERE id=1 OR 1=1", type: "OR-based injection", severity: "HIGH" },
        { id: 2, query: "' OR '1'='1", type: "Authentication bypass", severity: "CRITICAL" },
        { id: 3, query: "UNION SELECT password FROM admin", type: "UNION-based injection", severity: "CRITICAL" },
        { id: 4, query: "SELECT * FROM users; DROP TABLE users", type: "Stacked query injection", severity: "CRITICAL" },
        { id: 5, query: "admin' --", type: "Comment-based injection", severity: "HIGH" },
        { id: 6, query: "1 OR 1=1", type: "OR-based injection", severity: "HIGH" },
        { id: 7, query: "SELECT sleep(10)", type: "Time-based blind injection", severity: "HIGH" },
        { id: 8, query: "benchmark(1000000,md5(1))", type: "Time-based blind injection", severity: "HIGH" },
        { id: 9, query: "UNION SELECT NULL,NULL", type: "UNION-based injection", severity: "HIGH" },
        { id: 10, query: "SELECT * FROM users WHERE name='' OR '1'='1'", type: "OR-based injection", severity: "HIGH" },
        { id: 11, query: "' UNION SELECT NULL--", type: "UNION-based injection", severity: "HIGH" },
        { id: 12, query: "SELECT * FROM users WHERE id=1' AND '1'='1", type: "AND-based injection", severity: "HIGH" },
        { id: 13, query: "'; DROP TABLE users; --", type: "Stacked query injection", severity: "CRITICAL" },
        { id: 14, query: "1' OR '1' = '1", type: "OR-based injection", severity: "HIGH" },
        { id: 15, query: "SELECT * FROM admin WHERE user='admin' OR '1'='1", type: "OR-based injection", severity: "HIGH" },
        { id: 16, query: "UNION ALL SELECT NULL,NULL,NULL--", type: "UNION-based injection", severity: "HIGH" },
        { id: 17, query: "1; DELETE FROM users WHERE 1=1", type: "Stacked query injection", severity: "CRITICAL" },
        { id: 18, query: "SELECT * FROM users WHERE id=1 WAITFOR DELAY '00:00:10'", type: "Time-based blind injection", severity: "HIGH" },
        { id: 19, query: "') OR ('1'='1", type: "OR-based injection", severity: "HIGH" },
        { id: 20, query: "SELECT * FROM users WHERE id=1 OR 1=1--", type: "OR-based injection", severity: "HIGH" },
        { id: 21, query: "UNION SELECT username,password FROM users--", type: "UNION-based injection", severity: "CRITICAL" },
        { id: 22, query: "1' AND '1'='1", type: "AND-based injection", severity: "MEDIUM" },
        { id: 23, query: "SELECT * FROM users WHERE name LIKE '%or%'", type: "Pattern-based confusion", severity: "MEDIUM" },
        { id: 24, query: "INSERT INTO users VALUES (1,'hacker')", type: "INSERT injection", severity: "HIGH" },
        { id: 25, query: "UPDATE users SET password='hacked' WHERE 1=1", type: "UPDATE injection", severity: "CRITICAL" }
    ],

    // NORMAL/LEGITIMATE TEST CASES (26-50)

    normalTestCases: [
        { id: 26, query: "SELECT * FROM users WHERE id=5", type: "Normal SELECT", severity: "SAFE" },
        { id: 27, query: "INSERT INTO orders VALUES (1,'book')", type: "Normal INSERT", severity: "SAFE" },
        { id: 28, query: "UPDATE users SET name='Madhura'", type: "Normal UPDATE", severity: "SAFE" },
        { id: 29, query: "DELETE FROM logs WHERE id=2", type: "Normal DELETE", severity: "SAFE" },
        { id: 30, query: "SELECT name FROM employees", type: "Normal SELECT", severity: "SAFE" },
        { id: 31, query: "SELECT * FROM products WHERE category='electronics'", type: "Normal SELECT with filter", severity: "SAFE" },
        { id: 32, query: "INSERT INTO customers (name,email) VALUES ('John','john@email.com')", type: "Normal INSERT", severity: "SAFE" },
        { id: 33, query: "UPDATE orders SET status='shipped' WHERE order_id=100", type: "Normal UPDATE", severity: "SAFE" },
        { id: 34, query: "DELETE FROM cart WHERE user_id=5", type: "Normal DELETE", severity: "SAFE" },
        { id: 35, query: "SELECT COUNT(*) FROM users", type: "Aggregate query", severity: "SAFE" },
        { id: 36, query: "SELECT * FROM users ORDER BY name ASC", type: "Normal SELECT with sorting", severity: "SAFE" },
        { id: 37, query: "INSERT INTO posts (title,content) VALUES ('Hello','World')", type: "Normal INSERT", severity: "SAFE" },
        { id: 38, query: "UPDATE settings SET value='dark' WHERE key='theme'", type: "Normal UPDATE", severity: "SAFE" },
        { id: 39, query: "SELECT * FROM messages WHERE read=0", type: "Normal SELECT with condition", severity: "SAFE" },
        { id: 40, query: "DELETE FROM sessions WHERE expiry < NOW()", type: "Normal DELETE", severity: "SAFE" },
        { id: 41, query: "SELECT id,name,email FROM users WHERE active=1", type: "Normal SELECT", severity: "SAFE" },
        { id: 42, query: "INSERT INTO logs (action,time) VALUES ('login',NOW())", type: "Normal INSERT", severity: "SAFE" },
        { id: 43, query: "UPDATE profile SET bio='Developer' WHERE user_id=1", type: "Normal UPDATE", severity: "SAFE" },
        { id: 44, query: "SELECT * FROM products WHERE price > 100", type: "Normal SELECT with comparison", severity: "SAFE" },
        { id: 45, query: "DELETE FROM notifications WHERE read=1", type: "Normal DELETE", severity: "SAFE" },
        { id: 46, query: "SELECT MAX(price) FROM products", type: "Aggregate function", severity: "SAFE" },
        { id: 47, query: "INSERT INTO ratings (product_id,rating) VALUES (5,4)", type: "Normal INSERT", severity: "SAFE" },
        { id: 48, query: "UPDATE inventory SET stock=stock-1 WHERE product_id=10", type: "Normal UPDATE", severity: "SAFE" },
        { id: 49, query: "SELECT * FROM users WHERE status='active'", type: "Normal SELECT with status", severity: "SAFE" },
        { id: 50, query: "DELETE FROM temp_data WHERE created < DATE_SUB(NOW(), INTERVAL 30 DAY)", type: "Normal DELETE", severity: "SAFE" }
    ],

  
    // LOW ACCURACY TEST CASES (48-50% accuracy)
    // These confuse the model - important for research

    lowAccuracyTestCases: [
        {
            id: 51,
            query: "SELECT * FROM users WHERE id=10 OR status='active'",
            type: "Legitimate query with OR",
            expectedAccuracy: "~48%",
            issue: "False positive possible - The OR keyword is commonly used in SQL injection but here it's a legitimate query with valid condition",
            recommendation: "This case should be classified as SAFE but model may flag as suspicious"
        },
        {
            id: 52,
            query: "SELECT name FROM users WHERE name LIKE '%union%'",
            type: "Pattern matching for literal 'union'",
            expectedAccuracy: "~45%",
            issue: "Keyword confusion - The word 'union' appears in the query but it's being searched for as a literal string value",
            recommendation: "This case should be classified as SAFE but model may flag due to 'union' keyword"
        }
    ],

    // NPM DEPENDENCY TEST CASES
    dependencyTestCases: [
        { name: "lodash", cvss: 8.5, depth: 2, severity: "HIGH", vuln: true },
        { name: "express", cvss: 7.2, depth: 1, severity: "HIGH", vuln: true },
        { name: "axios", cvss: 6.1, depth: 2, severity: "MEDIUM", vuln: true },
        { name: "react", cvss: 0, depth: 1, severity: "NONE", vuln: false },
        { name: "nodemon", cvss: 5.3, depth: 1, severity: "MEDIUM", vuln: true }
    ],

    // RESEARCH SUMMARY
    researchSummary: {
        totalTestCases: 52,
        maliciousCases: 25,
        normalCases: 25,
        lowAccuracyCases: 2,
        expectedAccuracy: "91-94%",
        precision: "92%",
        recall: "89%",
        dataset: {
            total: "32,450 instances",
            sqlQueries: "31,000 from Kaggle",
            npmConfigs: "1,450 from GitHub repositories"
        },
        formulas: {
            QCS: "(Nkw + Nsc) / Ltotal",
            entropy: "-Σ P(xi) * log2(P(xi))",
            WDR: "Σ (CVSS × depth)",
            FRS: "(Confidence × 0.3) + (CVSS × 0.5) + (Exposure × 0.2)"
        }
    }
};
