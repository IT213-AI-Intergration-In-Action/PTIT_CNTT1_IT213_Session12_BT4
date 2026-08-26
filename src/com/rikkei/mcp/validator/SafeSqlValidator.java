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
