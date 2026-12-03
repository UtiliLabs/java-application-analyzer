package io.javaapplicationanalyzer.model;

import java.util.*;

/** A producer's independently enumerated target set. An incomplete enumeration is never a denominator. */
public final class RuleScopeProof {
    public final String ruleId, scope;
    public final Set<String> expectedSiteIds;
    public final boolean enumerationComplete;
    public RuleScopeProof(String ruleId,String scope,Collection<String> targetIds,boolean complete){
        this.ruleId=Objects.requireNonNull(ruleId);this.scope=Objects.requireNonNull(scope);
        this.expectedSiteIds=Collections.unmodifiableSet(new TreeSet<>(targetIds));this.enumerationComplete=complete;
    }
    /** Join independently enumerated, disjoint producer scopes without losing an
     * earlier denominator when a rule has several syntax/business producers. */
    public static RuleScopeProof merge(RuleScopeProof a,RuleScopeProof b){
        if(!a.ruleId.equals(b.ruleId)||a.scope.equals(b.scope))throw new IllegalArgumentException("overlapping rule scope");
        Set<String> ids=new TreeSet<>(a.expectedSiteIds);boolean disjoint=Collections.disjoint(ids,b.expectedSiteIds);ids.addAll(b.expectedSiteIds);
        return new RuleScopeProof(a.ruleId,a.scope+"+"+b.scope,ids,disjoint&&a.enumerationComplete&&b.enumerationComplete);
    }
}
