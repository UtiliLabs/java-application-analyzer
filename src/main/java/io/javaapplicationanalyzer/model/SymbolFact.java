package io.javaapplicationanalyzer.model;

import java.util.*;

/** 파서가 발견한 소스 선언. 선언과 런타임 심볼/타입 귀속을 혼동하지 않는 불변 레코드. */
public final class SymbolFact {
    public enum Kind { TYPE, METHOD, CONSTRUCTOR, FIELD, PARAMETER }
    public final String id,ownerId,module,file,name,signature,declaredType,evidence;
    public final Kind kind;
    public final Confidence confidence;
    public final List<String> parentTypes;
    public SymbolFact(String id,String ownerId,Kind kind,String module,String file,String name,String signature,String declaredType,String evidence,Confidence confidence,Collection<String> parentTypes){
        this.id=Objects.requireNonNull(id);this.ownerId=Objects.requireNonNull(ownerId);this.kind=Objects.requireNonNull(kind);this.module=Objects.requireNonNull(module);this.file=Objects.requireNonNull(file);this.name=Objects.requireNonNull(name);this.signature=Objects.requireNonNull(signature);this.declaredType=Objects.requireNonNull(declaredType);this.evidence=Objects.requireNonNull(evidence);this.confidence=Objects.requireNonNull(confidence);this.parentTypes=Collections.unmodifiableList(new ArrayList<>(parentTypes));
    }
}
