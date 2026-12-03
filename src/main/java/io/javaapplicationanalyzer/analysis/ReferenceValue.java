package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;

/** Reference facts independent of personal-data provenance. A value without
 * an origin can still have a known runtime class or null state. No literal
 * content is retained in path state or published to reports. */
enum ReferenceValue {
    NULL(Nullness.NULL,null), NON_NULL(Nullness.NON_NULL,null), STRING(Nullness.NON_NULL,"java.lang.String"),
    // 실행된 저장은 확인됐지만 참조의 값과 null 여부는 임의의 입력에 따라 달라진다.
    NULLABLE(null,null);
    enum Nullness { NULL, NON_NULL }
    final Nullness nullness;
    final String exactType;
    ReferenceValue(Nullness nullness,String exactType){this.nullness=nullness;this.exactType=exactType;}
    static boolean knownNullness(ReferenceValue value){return value!=null&&value.nullness!=null;}
    static ReferenceValue literal(LiteralTree literal){
        if(literal.getKind()==Tree.Kind.NULL_LITERAL)return NULL;
        if(literal.getKind()==Tree.Kind.STRING_LITERAL)return STRING;
        return NON_NULL;
    }
}
