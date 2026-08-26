package com.rikkei.mcp.validator;

public class MainTest {
    public static void main(String[] args) {
        String[] testCases = {
            "SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED'",
            "select count(*) from deliveries limit 20",
            "SELECT * FROM deliveries LIMIT 5000",
            "DROP TABLE deliveries;",
            "SELECT * FROM deliveries WHERE 1=1 -- delete from deliveries"
        };
        
        System.out.println("--- KẾT QUẢ TEST CASES ---");
        for (int i = 0; i < testCases.length; i++) {
            System.out.println("Input " + (i + 1) + ": \"" + testCases[i] + "\"");
            try {
                String result = SafeSqlValidator.validateAndSanitize(testCases[i]);
                System.out.println("-> Output: \"" + result + "\"");
            } catch (Exception e) {
                System.out.println("-> Exception: " + e.getClass().getSimpleName() + "(\"" + e.getMessage() + "\")");
            }
            System.out.println();
        }
    }
}
