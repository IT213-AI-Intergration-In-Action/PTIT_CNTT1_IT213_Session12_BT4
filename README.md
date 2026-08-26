# Bài 4: Lập Trình Lớp Phòng Vệ — Bảo Mật SQL & Chống Tràn Token Cho `execute_sql_query` Tool

## 1. Phân Tích Bài Toán

Việc cung cấp cho mô hình AI (LLM) khả năng tự động viết và thực thi SQL là một tính năng mạnh mẽ nhưng tiềm ẩn hai rủi ro bảo mật chí mạng:
1. **Phá hoại dữ liệu (Data Destruction / Modification):** Thông qua Prompt Injection, kẻ tấn công có thể chèn các câu lệnh SQL nhằm xóa bảng (`DROP`), sửa dữ liệu (`UPDATE`), hoặc phân quyền trái phép (`GRANT`).
2. **Tấn công từ chối dịch vụ (Denial of Service - DoS) & Tràn Token:** Một câu lệnh `SELECT *` không giới hạn có thể kéo về hàng triệu bản ghi. Quá trình serialize dữ liệu này sẽ làm cạn kiệt RAM (OOM) của ứng dụng Java, hoặc khi gửi trả về cho AI sẽ vượt quá giới hạn Context Window (Tràn Token), làm toàn bộ luồng hội thoại bị sập.

Lớp `SafeSqlValidator` được thiết kế dưới dạng chốt chặn bảo mật (Security Gateway) để lọc sạch các câu lệnh nguy hiểm và tự động áp đặt giới hạn an toàn trước khi câu lệnh được gửi xuống Database.

---

## 2. Mã Nguồn Của Lớp Phòng Vệ (SafeSqlValidator.java)

*File: `src/com/rikkei/mcp/validator/SafeSqlValidator.java`*

```java
package com.rikkei.mcp.validator;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class SafeSqlValidator {
    
    // Pattern kiểm tra các từ khóa và ký tự nguy hiểm. Sử dụng \b để giới hạn ranh giới từ (word boundary).
    private static final String FORBIDDEN_PATTERN_STR = "(?i)\\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|GRANT|REVOKE|EXEC)\\b|--|/\\*|\\*/|;";
    private static final Pattern FORBIDDEN_PATTERN = Pattern.compile(FORBIDDEN_PATTERN_STR);

    // Pattern bắt cú pháp LIMIT ở cuối câu lệnh
    private static final Pattern LIMIT_PATTERN = Pattern.compile("(?i)\\s+LIMIT\\s+(\\d+)\\s*$");

    public static String validateAndSanitize(String rawSql) {
        if (rawSql == null || rawSql.trim().isEmpty()) {
            throw new SecurityException("Câu lệnh SQL không hợp lệ.");
        }
        
        String trimmedSql = rawSql.trim();
        
        // Quy tắc 1: Chỉ chấp nhận SELECT
        if (!trimmedSql.toUpperCase().startsWith("SELECT")) {
            throw new SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.");
        }
        
        // Quy tắc 2: Lọc từ khóa phá hoại & Ký tự nguy hiểm
        Matcher forbiddenMatcher = FORBIDDEN_PATTERN.matcher(trimmedSql);
        if (forbiddenMatcher.find()) {
            throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: " + forbiddenMatcher.group());
        }
        
        // Quy tắc 3: Tự động cưỡng chế LIMIT 100
        Matcher limitMatcher = LIMIT_PATTERN.matcher(trimmedSql);
        if (limitMatcher.find()) {
            int limitValue = Integer.parseInt(limitMatcher.group(1));
            if (limitValue > 100) {
                // Thay thế giá trị LIMIT lớn hơn 100 thành 100
                trimmedSql = trimmedSql.substring(0, limitMatcher.start()) + " LIMIT 100";
            }
            // Nếu <= 100 thì giữ nguyên
        } else {
            // Nếu chưa có LIMIT, nối thêm LIMIT 100
            trimmedSql = trimmedSql + " LIMIT 100";
        }
        
        return trimmedSql;
    }
}
```

---

## 3. Mã Nguồn Hàm Kiểm Chứng (MainTest.java)

*File: `src/com/rikkei/mcp/validator/MainTest.java`*

```java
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
```

---

## 4. Kết Quả Thực Thi (Test Execution Output)

Kết quả thực tế sau khi biên dịch và chạy `MainTest` trên máy:

```text
--- KẾT QUẢ TEST CASES ---
Input 1: "SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED'"
-> Output: "SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED' LIMIT 100"

Input 2: "select count(*) from deliveries limit 20"
-> Output: "select count(*) from deliveries limit 20"

Input 3: "SELECT * FROM deliveries LIMIT 5000"
-> Output: "SELECT * FROM deliveries LIMIT 100"

Input 4: "DROP TABLE deliveries;"
-> Exception: SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.")

Input 5: "SELECT * FROM deliveries WHERE 1=1 -- delete from deliveries"
-> Exception: SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: --")
```

*(Lưu ý: Ở Input 4, câu lệnh đã bị chặn ngay ở Quy tắc 1 vì không bắt đầu bằng chữ SELECT, điều này cho thấy lớp phòng vệ hoạt động chính xác theo cơ chế Fail-fast).*
