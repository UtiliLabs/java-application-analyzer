package io.javaapplicationanalyzer.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.LinkedHashSet;
import java.util.Objects;

/** 파일 탐색 결과의 불변 스냅샷. 분석 완료 건수로 사용하지 않는다. */
public final class Inventory {
    public final List<SourceFile> files;
    public final List<Diagnostic> diagnostics;
    public final int excluded;
    /** Candidate identities collected before size/admission filtering by the discovery producer.
     * Null means the caller supplied an inventory without traversal evidence. */
    public final DiscoveryProof discoveryProof;
    public static final class DiscoveryProof {
        public final Set<String> candidates;
        public final boolean traversalComplete;
        public DiscoveryProof(Set<String> candidates,boolean traversalComplete){
            this.candidates=Collections.unmodifiableSet(new LinkedHashSet<>(Objects.requireNonNull(candidates)));
            this.traversalComplete=traversalComplete;
        }
    }
    /** 외부 목록의 이후 변경이 결과에 반영되지 않도록 복사한다. */
    public Inventory(List<SourceFile> files, List<Diagnostic> diagnostics, int excluded) {
        this(files, diagnostics, excluded, null);
    }
    public Inventory(List<SourceFile> files,List<Diagnostic> diagnostics,int excluded,DiscoveryProof discoveryProof){
        this.discoveryProof=discoveryProof;
        this.files = Collections.unmodifiableList(new ArrayList<>(files));
        this.diagnostics = Collections.unmodifiableList(new ArrayList<>(diagnostics));
        this.excluded = excluded;
    }
}
