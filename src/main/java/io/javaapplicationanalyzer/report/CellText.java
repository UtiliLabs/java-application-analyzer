package io.javaapplicationanalyzer.report;

import java.util.*;

/**
 * 통합 보고서의 텍스트를 UTF-16 코드 단위 상한으로 무손실 분할한다.
 * 실제 XLSX 행 배치 및 가시 높이 검증은 별도 렌더러 책임이다.
 */
public final class CellText {
    /** Excel 셀의 보수적 UTF-16 코드 단위 상한. */
    public static final int EXCEL_MAX = 32767;
    /** 정적 분할 유틸리티. */
    private CellText() { }
    /**
     * 문자열을 상한 이내로 나누되 줄바꿈과 보조 평면 문자를 보존한다.
     * @param text 원본 문자열
     * @param limit 조각당 최대 UTF-16 길이(2~32767)
     * @return 순서대로 결합하면 원본과 동일한 읽기 전용 조각 목록
     */
    public static List<String> split(String text, int limit) {
        Objects.requireNonNull(text);
        if (limit < 2 || limit > EXCEL_MAX) throw new IllegalArgumentException("cell limit");
        if (text.isEmpty()) return Collections.singletonList("");
        List<String> parts = new ArrayList<>();
        int from = 0;
        while (from < text.length()) {
            int end = from + Math.min(limit, text.length()-from);
            if (end < text.length()) {
                // 가능하면 줄 단위로 나눈다. 줄바꿈도 보존하여 결합 시 원문과 일치한다.
                int newline = text.lastIndexOf('\n', end-1);
                if (newline >= from && newline-from >= limit/2) end=newline+1;
                if (Character.isHighSurrogate(text.charAt(end-1)) && Character.isLowSurrogate(text.charAt(end))) end--;
            }
            parts.add(text.substring(from,end)); from=end;
        }
        return Collections.unmodifiableList(parts);
    }
}
