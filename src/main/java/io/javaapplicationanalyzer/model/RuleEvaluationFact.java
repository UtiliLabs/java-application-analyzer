package io.javaapplicationanalyzer.model;

import java.util.*;

/** Immutable policy/rule evidence. Missing findings do not imply full coverage or safety. */
public final class RuleEvaluationFact {
    public enum Outcome { FINDING, SUSPECTED, CONTROL_OBSERVED, CONTROL_UNCONFIRMED, NOT_ANALYZED, NOT_DETECTED, NOT_APPLICABLE }
    public enum Coverage { INCOMPLETE, DISABLED, COMPLETE, NOT_RUN, LIMITED }
    public enum Applicability { APPLICABLE, NOT_APPLICABLE, UNKNOWN }
    public enum Execution { EVIDENCE_RECORDED, NOT_PROVEN, DISABLED }
    public final Applicability applicability;
    public final Execution execution;
    public final boolean locked;
    /** Actual evaluator sites and an independently proven denominator, when available. */
    public final int knownSites, evaluatedSites, unresolvedSites, disabledSites;
    public final Integer expectedSites;
    public final List<String> siteIds;
    public final String ruleId;
    public final Coverage coverage;
    public final Set<Outcome> outcomes;
    public final List<String> findingIds, observationIds;
    public RuleEvaluationFact(String ruleId,Coverage coverage,Collection<Outcome> outcomes,Collection<String> findingIds){
        this(ruleId,coverage,outcomes,findingIds,Collections.emptyList());
    }
    public RuleEvaluationFact(String ruleId,Coverage coverage,Collection<Outcome> outcomes,Collection<String> findingIds,Collection<String> observationIds){
        this(ruleId,coverage,outcomes,findingIds,observationIds,Collections.emptyList(),false);
    }
    public RuleEvaluationFact(String ruleId,Coverage coverage,Collection<Outcome> outcomes,Collection<String> findingIds,Collection<String> observationIds,Collection<RuleSiteFact> sites,boolean locked){
        this(ruleId,coverage,outcomes,findingIds,observationIds,sites,locked,null);
    }
    public RuleEvaluationFact(String ruleId,Coverage coverage,Collection<Outcome> outcomes,Collection<String> findingIds,Collection<String> observationIds,Collection<RuleSiteFact> sites,boolean locked,RuleScopeProof proof){
        this.ruleId=Objects.requireNonNull(ruleId);Objects.requireNonNull(coverage);this.locked=locked;
        Map<String,RuleSiteFact> unique=new TreeMap<>();for(RuleSiteFact site:sites){if(!ruleId.equals(site.ruleId))throw new IllegalArgumentException("rule site mismatch");unique.merge(site.id,site,RuleSiteFact::merge);}
        this.siteIds=Collections.unmodifiableList(new ArrayList<>(unique.keySet()));this.knownSites=unique.size();int evaluated=0,unresolved=0,disabled=0;
        for(RuleSiteFact site:unique.values()){switch(site.state){case EVALUATED:evaluated++;break;case UNRESOLVED:unresolved++;break;case DISABLED:disabled++;break;}}
        evaluatedSites=evaluated;unresolvedSites=unresolved;disabledSites=disabled;
        boolean denominator=proof!=null&&proof.enumerationComplete&&ruleId.equals(proof.ruleId)&&proof.expectedSiteIds.containsAll(unique.keySet());
        expectedSites=denominator?proof.expectedSiteIds.size():null;
        boolean complete=denominator&&proof.expectedSiteIds.equals(unique.keySet())&&unresolved==0&&disabled==0;
        this.coverage=coverage==Coverage.COMPLETE&&!complete?Coverage.INCOMPLETE:coverage;
        boolean evidence=knownSites>0||!findingIds.isEmpty()||!observationIds.isEmpty();
        applicability=evidence||expectedSites!=null&&expectedSites>0?Applicability.APPLICABLE:expectedSites!=null&&expectedSites==0?Applicability.NOT_APPLICABLE:Applicability.UNKNOWN;
        execution=this.coverage==Coverage.DISABLED?Execution.DISABLED:evidence||expectedSites!=null&&expectedSites==0?Execution.EVIDENCE_RECORDED:Execution.NOT_PROVEN;
        this.outcomes=Collections.unmodifiableSet(new TreeSet<>(outcomes));
        this.findingIds=Collections.unmodifiableList(new ArrayList<>(new TreeSet<>(findingIds)));
        this.observationIds=Collections.unmodifiableList(new ArrayList<>(new TreeSet<>(observationIds)));
    }
}
