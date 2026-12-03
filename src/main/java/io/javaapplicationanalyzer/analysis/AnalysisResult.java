package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.*;
import java.util.*;

/** 현재 기반 단계의 결과. 발견 파일과 분석 완료 파일은 다른 개념이다. */
public final class AnalysisResult {
    public final Inventory inventory;
    public final List<Diagnostic> diagnostics;
    public final List<Declaration> declarations;
    /** 탐색 진단과 분석 진단을 합치고 외부 수정으로부터 결과 목록을 보호한다. */
    public AnalysisResult(Inventory inventory, Collection<Diagnostic> diagnostics, Collection<Declaration> declarations) {
        this.inventory = inventory;
        List<Diagnostic> all = new ArrayList<>(inventory.diagnostics); all.addAll(diagnostics);
        this.diagnostics = Collections.unmodifiableList(all);
        this.declarations = Collections.unmodifiableList(new ArrayList<>(declarations));
    }
    /** XML 선언 유형과 상대 경로·파서 위치를 보존하는 최소 근거 레코드. */
    public static final class Declaration {
        public final String id, kind, path, name;
        public final int line, column;
        /** 선언 위치를 포함한 현재 실행의 식별자를 생성한다. 줄 이동 시 ID가 바뀔 수 있다. */
        public Declaration(String kind, String path, String name, int line, int column) { this.id = StableId.of("DECL", kind,path,name,Integer.toString(line),Integer.toString(column)); this.kind=kind; this.path=path; this.name=name; this.line=line; this.column=column; }
    }
}
