package io.javaapplicationanalyzer.model;

import java.util.Objects;

/** Immutable static control observation. Not a finding, policy decision, or runtime proof. */
public final class RuleObservationFact {
    public final String id,ruleId,symbolId,evidence;
    public final RuleEvaluationFact.Outcome outcome;
    public RuleObservationFact(String ruleId,String symbolId,String occurrence,String evidence,RuleEvaluationFact.Outcome outcome){
        this.ruleId=Objects.requireNonNull(ruleId);this.symbolId=Objects.requireNonNull(symbolId);this.evidence=Objects.requireNonNull(evidence);
        if(outcome!=RuleEvaluationFact.Outcome.CONTROL_OBSERVED&&outcome!=RuleEvaluationFact.Outcome.CONTROL_UNCONFIRMED)throw new IllegalArgumentException("control observation status");
        this.outcome=outcome;this.id=StableId.of("OBS",ruleId,symbolId,Objects.requireNonNull(occurrence));
    }
}
