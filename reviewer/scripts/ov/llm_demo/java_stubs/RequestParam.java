// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package org.springframework.web.bind.annotation;
public @interface RequestParam { String value() default ""; String name() default ""; boolean required() default true; String defaultValue() default ""; }
