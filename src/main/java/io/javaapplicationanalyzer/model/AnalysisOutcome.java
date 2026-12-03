package io.javaapplicationanalyzer.model;

import java.util.Collection;

/** 정상 게시 결과의 상태와 프로세스 종료 코드를 하나의 정책으로 결정한다. I/O 실패·취소는 별도 처리한다. */
public enum AnalysisOutcome {
    COMPLETE("COMPLETE",0), PARTIAL("PARTIAL",3), POLICY_FAILED("COMPLETE",5);
    public final String status;public final int exitCode;
    AnalysisOutcome(String status,int exitCode){this.status=status;this.exitCode=exitCode;}
    /** 미해결 범위가 있는 경우 발견된 정책 위반과 별도로 부분 분석을 우선한다. */
    public static AnalysisOutcome resolve(Collection<Diagnostic> diagnostics,boolean incompleteRecords,boolean policyFailed){
        boolean incomplete=incompleteRecords||diagnostics.stream().anyMatch(d->d.confidence==Confidence.PARTIAL||d.confidence==Confidence.UNRESOLVED||d.confidence==Confidence.UNSUPPORTED);
        return incomplete?PARTIAL:policyFailed?POLICY_FAILED:COMPLETE;
    }
}
