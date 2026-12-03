package io.javaapplicationanalyzer.model;

/** Immutable per-declaration evidence for the bounded Java body coverage proof.
 * RESOLVED is not a runtime safety claim or whole-program rule coverage. */
public final class BodyCoverageFact {
    public enum State { RESOLVED, UNRESOLVED, NOT_APPLICABLE }
    public final String symbolId, evidence;
    public final State body, declaration;
    public BodyCoverageFact(String symbolId,String evidence,State body,State declaration){
        this.symbolId=java.util.Objects.requireNonNull(symbolId);
        this.evidence=java.util.Objects.requireNonNull(evidence);
        this.body=java.util.Objects.requireNonNull(body);
        this.declaration=java.util.Objects.requireNonNull(declaration);
    }
}
