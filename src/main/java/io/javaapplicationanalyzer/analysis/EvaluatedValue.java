package io.javaapplicationanalyzer.analysis;

import java.util.Objects;

/** Immutable evaluation-time value: semantic facts and independent provenance.
 * Null provenance does not mean that the Java value is null or unknown. */
final class EvaluatedValue<V> {
    final V origin;
    final ValueFacts facts;
    final ArgumentBinding argumentBinding;
    EvaluatedValue(V origin,ValueFacts facts){this(origin,facts,null);}
    private EvaluatedValue(V origin,ValueFacts facts,ArgumentBinding binding){this.origin=origin;this.facts=Objects.requireNonNull(facts);this.argumentBinding=binding;}
    EvaluatedValue<V> withArgumentBinding(ArgumentBinding binding){return binding==null?this:new EvaluatedValue<>(origin,facts,binding);}
    private static final EvaluatedValue<?> UNKNOWN=new EvaluatedValue<>(null,ValueFacts.UNKNOWN);
    @SuppressWarnings("unchecked") static <V> EvaluatedValue<V> unknown(){return (EvaluatedValue<V>)UNKNOWN;}
}
