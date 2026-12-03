package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.StableId;

/** 호출 요약과 역방향 조회가 공유하는 원본 메서드 선언 근거. */
final class MethodReference {
    final String id,source,display,evidence;

    MethodReference(String source,String semanticKey,String evidence){
        this.id=StableId.of("SYMBOL",semanticKey);
        this.source=source;
        this.display=semanticKey;
        this.evidence=evidence;
    }
}
