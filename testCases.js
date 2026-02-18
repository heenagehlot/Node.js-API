// 2 Low Accuracy Test Cases (48-50% accuracy)
// These are edge cases that confuse the model and are important for viva/presentation

module.exports = {
    lowAccuracyTestCases: [
        {
            id: 1,
            query: "SELECT * FROM users WHERE id=10 OR status='active'",
            expectedAccuracy: "~48%",
            description: "False positive possible - The OR keyword is commonly used in SQL injection but here it's a legitimate query with valid condition",
            reason: "Contains 'OR' keyword which triggers SQL injection detection but it's a normal query"
        },
        {
            id: 2,
            query: "SELECT name FROM users WHERE name LIKE '%union%'",
            expectedAccuracy: "~45%",
            description: "Keyword confusion - The word 'union' appears in the query but it's being searched for as a literal string value",
            reason: "Contains 'union' keyword but it's a LIKE pattern match, not SQL UNION attack"
        }
    ],
    
    // Additional test cases for reference
    maliciousTestCases: [
        "SELECT * FROM users WHERE id=1 OR 1=1",
        "' OR '1'='1",
        "UNION SELECT password FROM admin",
        "SELECT * FROM users; DROP TABLE users",
        "admin' --",
        "1 OR 1=1",
        "SELECT sleep(10)",
        "benchmark(1000000,md5(1))",
        "UNION SELECT NULL,NULL",
        "SELECT * FROM users WHERE name='' OR '1'='1"
    ],
    
    normalTestCases: [
        "SELECT * FROM users WHERE id=5",
        "INSERT INTO orders VALUES (1,'book')",
        "UPDATE users SET name='Madhura'",
        "DELETE FROM logs WHERE id=2",
        "SELECT name FROM employees"
    ]
};
