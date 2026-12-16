// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package com.fasterxml.jackson.databind;
public enum DeserializationFeature { FAIL_ON_UNKNOWN_PROPERTIES, FAIL_ON_NULL_FOR_PRIMITIVES, USE_BIG_DECIMAL_FOR_FLOATS }
