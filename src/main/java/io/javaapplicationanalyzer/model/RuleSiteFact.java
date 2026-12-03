package io.javaapplicationanalyzer.model;

import java.util.Objects;

/** 평가한 대상 또는 실제 종료 근거로 규칙의 범위에서 제외한 대상. */
public final class RuleSiteFact {
    public enum State { EVALUATED, UNRESOLVED, DISABLED }
    public final String id, ruleId, symbolId, evidence;
    public final State state;
    public RuleSiteFact(String ruleId,String symbolId,String ordinal,String evidence,State state){
        this(StableId.of("RULE_SITE",ruleId,symbolId,ordinal),ruleId,symbolId,state,evidence);
    }
    private RuleSiteFact(String id,String ruleId,String symbolId,State state,String evidence){
        this.ruleId=Objects.requireNonNull(ruleId);this.symbolId=Objects.requireNonNull(symbolId);
        this.id=Objects.requireNonNull(id);this.evidence=Objects.requireNonNull(evidence);this.state=Objects.requireNonNull(state);
    }
    /** A single site can be seen in several entry scopes. Conflicting visits
     * never become a proven evaluation by traversal order. */
    public static RuleSiteFact merge(RuleSiteFact a,RuleSiteFact b){
        if(!a.id.equals(b.id)||!a.ruleId.equals(b.ruleId)||!a.symbolId.equals(b.symbolId))throw new IllegalArgumentException("rule site identity mismatch");
        if(a.state==b.state&&a.evidence.equals(b.evidence))return a;
        String evidence=a.evidence.compareTo(b.evidence)<=0?a.evidence:b.evidence;
        return new RuleSiteFact(a.id,a.ruleId,a.symbolId,State.UNRESOLVED,evidence);
    }
}
