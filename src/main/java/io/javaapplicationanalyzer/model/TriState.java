package io.javaapplicationanalyzer.model;

/** 양성 근거가 우선하며 불완전한 범위를 음성으로 집계하지 않는다. */
public enum TriState {
    Y, N, U;
    /**
     * 확인된 양성이 있으면 Y, 충분히 분석한 음성이면 N, 그 외에는 U를 반환한다.
     * @param confirmedPositive 양성 근거 확인 여부
     * @param complete 해당 항목의 분석 범위 완료 여부
     * @param unresolvedCandidate 미해결 후보 존재 여부
     * @return 사용자 필터용 판단 상태
     */
    public static TriState evaluate(boolean confirmedPositive, boolean complete, boolean unresolvedCandidate) {
        return confirmedPositive ? Y : complete && !unresolvedCandidate ? N : U;
    }
}
