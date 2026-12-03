package io.javaapplicationanalyzer.model;

/** 미해결·실패·제외 등의 분석 한계와 사용자 조치를 보존하는 불변 진단. */
public final class Diagnostic {
    public final String code, path, reason, action;
    public final Confidence confidence;
    /** 진단 코드, 상대 경로, 신뢰 상태, 사유 및 조치를 초기화한다. */
    public Diagnostic(String code, String path, Confidence confidence, String reason, String action) {
        this.code = code; this.path = path; this.confidence = confidence; this.reason = reason; this.action = action;
    }
}
