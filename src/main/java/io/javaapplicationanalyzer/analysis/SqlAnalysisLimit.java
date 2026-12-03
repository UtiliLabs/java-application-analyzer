package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.*;

/** SQL 분석 한도를 초과하면 구문 미지원과 구별한다. 원문/값을 예외에 포함하지 않는다. */
final class SqlAnalysisLimit extends IllegalArgumentException {
    private static final long serialVersionUID=1L;

    final String code;
    final int limit;
    SqlAnalysisLimit(String code, int limit) {
        super(code + " / limit=" + limit);
        this.code = code; this.limit = limit;
    }
    Diagnostic diagnostic(FindingScope scope) {
        return new Diagnostic(code, scope.file, Confidence.PARTIAL,
                "SQL 분석 한도 초과 (" + limit + "); 해당 구조의 분석 결과 미확정",
                "SQL 구조를 분리해 검토하거나 지원 한도를 확인하세요. 원문 값은 출력하지 않습니다.");
    }
    void record(SemanticEntry row) {
        Diagnostic d = diagnostic(row.sqlDeclaration);
        row.analysisDiagnostics.add(d);
        row.add("DIAGNOSTICS", d.code + " / " + d.reason);
    }
}
