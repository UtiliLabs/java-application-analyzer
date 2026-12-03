package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.SourceFile;
import io.javaapplicationanalyzer.model.Diagnostic;
import java.util.List;

/** 내장 분석기 경계. 외부 플러그인이나 대상 코드 로딩을 사용하지 않는다. */
public interface SourceAnalyzer {
    /** 파일의 발견 유형으로 이 분석기가 처리할 수 있는지 판단한다. */
    boolean supports(SourceFile file);
    /** 파일을 읽기 전용으로 분석하고 검증된 선언 또는 분석 한계 진단을 추가한다. */
    void analyze(SourceFile file, List<AnalysisResult.Declaration> declarations, List<Diagnostic> diagnostics);
}
