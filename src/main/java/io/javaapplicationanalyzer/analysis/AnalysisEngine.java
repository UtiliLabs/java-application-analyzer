package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.config.Settings;
import java.util.*;

/** XML 선언 수집 전용 단계. 독립 실행과 전체 파이프라인의 책임을 구분한다. */
public final class AnalysisEngine {
    private final List<SourceAnalyzer> analyzers;
    /** 현재 검증된 내장 분석기만 고정 순서로 등록한다. */
    public AnalysisEngine() { this(Settings.defaults()); }
    /** 유효 정책의 파일 읽기 상한을 선언 분석에도 적용한다. */
    public AnalysisEngine(Settings settings) { analyzers = Collections.singletonList(new XmlDeclarationAnalyzer(settings.maxFileBytes)); }
    /**
     * 발견된 파일을 분석기에 전달하고 선언 및 진단을 불변 결과로 모은다.
     *
     * @param inventory 읽기 전용 탐색 결과
     * @return 현재 구현 범위의 부분 분석 결과
     */
    public AnalysisResult analyze(Inventory inventory) { return collect(inventory,false); }
    AnalysisResult collectForPipeline(Inventory inventory) {return collect(inventory,true);}
    private AnalysisResult collect(Inventory inventory,boolean pipeline) {
        List<Diagnostic> diagnostics = new ArrayList<>(); List<AnalysisResult.Declaration> declarations = new ArrayList<>();
        for (SourceFile f : inventory.files) {
            // 대량의 선언으로 인한 메모리 고갈을 제한한다.
            if (declarations.size() >= 100000) {
                diagnostics.add(new Diagnostic("DECL_LIMIT", f.relativePath, Confidence.PARTIAL, "선언 수집 상한 도달", "분석 범위를 분리하세요."));
                break;
            }
            for (SourceAnalyzer a : analyzers) if (a.supports(f)) a.analyze(f,declarations,diagnostics);
        }
        // 독립 호출은 선언 수집 단계 밖의 파일을 처리한 것으로 간주하지 않는다.
        if(!pipeline)for(SourceFile f:inventory.files)diagnostics.add(new Diagnostic("DECLARATION_ONLY",f.relativePath,Confidence.PARTIAL,"XML 선언 수집 전용 호출 / "+f.kind+" 의미 분석 미실행","전체 분석 파이프라인을 실행하세요."));
        return new AnalysisResult(inventory,diagnostics,declarations);
    }
}
