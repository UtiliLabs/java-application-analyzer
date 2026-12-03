package io.javaapplicationanalyzer.analysis;

import java.util.*;

/** Exception type and identity are separate facts. An identity is introduced
 * only for a proven new Throwable, not an inferred type or a JVM fault. */
final class ExceptionOutcome {
    final Set<Object> lineage;
    final Set<Object> upperBound;
    final boolean mayBeNull;
    final List<ExceptionOutcome> secondary;
    final boolean secondaryComplete;
    final Object identity;
    final Boolean suppressionEnabled;

    private ExceptionOutcome(Set<Object> lineage,Set<Object> upperBound,boolean mayBeNull,List<ExceptionOutcome> secondary,boolean secondaryComplete,Object identity,Boolean suppressionEnabled){
        this.lineage=lineage==null?null:Collections.unmodifiableSet(new LinkedHashSet<>(lineage));
        this.upperBound=upperBound==null?null:Collections.unmodifiableSet(new LinkedHashSet<>(upperBound));this.mayBeNull=mayBeNull;
        this.secondary=Collections.unmodifiableList(new ArrayList<>(secondary));
        this.secondaryComplete=secondaryComplete;
        this.identity=identity;this.suppressionEnabled=suppressionEnabled;
    }
    static ExceptionOutcome primary(Set<Object> lineage){
        return new ExceptionOutcome(lineage,null,false,Collections.emptyList(),true,null,null);
    }
    static ExceptionOutcome fresh(Set<Object> lineage){
        return new ExceptionOutcome(lineage,null,false,Collections.emptyList(),true,new Object(),true);
    }
    /** 선언 예외의 하위 타입과 null 역참조를 정확한 런타임 타입으로 확정하지 않는다. */
    static ExceptionOutcome bounded(Set<Object> bound,boolean mayBeNull){
        return new ExceptionOutcome(null,Objects.requireNonNull(bound),mayBeNull,Collections.emptyList(),true,null,null);
    }
    boolean knownType(){return lineage!=null&&!lineage.isEmpty();}
    /** 해석된 상한도 예외 종료 효과를 운반할 수 있으며 정확한 런타임 타입은 별개다. */
    boolean hasTypeEvidence(){return knownType()||upperBound!=null&&!upperBound.isEmpty();}
    Boolean sameIdentity(ExceptionOutcome other){
        if(identity!=null&&other.identity!=null)return identity==other.identity;
        if(knownType()&&other.knownType()&&!Objects.equals(lineage.iterator().next(),other.lineage.iterator().next()))return false;
        return null;
    }
    ExceptionOutcome afterCloseFailure(ExceptionOutcome close){
        Objects.requireNonNull(close);
        if(Boolean.FALSE.equals(suppressionEnabled))return this;
        if(secondary.size()>=32)return new ExceptionOutcome(lineage,upperBound,mayBeNull,secondary,false,identity,suppressionEnabled);
        List<ExceptionOutcome> ordered=new ArrayList<>(secondary);
        ordered.add(close);
        return new ExceptionOutcome(lineage,upperBound,mayBeNull,ordered,secondaryComplete&&Boolean.TRUE.equals(suppressionEnabled)&&close.knownType()&&close.secondaryComplete,identity,suppressionEnabled);
    }
    @Override public boolean equals(Object other){
        if(this==other)return true;
        if(!(other instanceof ExceptionOutcome))return false;
        ExceptionOutcome e=(ExceptionOutcome)other;
        return identity==e.identity&&Objects.equals(suppressionEnabled,e.suppressionEnabled)&&secondaryComplete==e.secondaryComplete&&Objects.equals(lineage,e.lineage)&&Objects.equals(upperBound,e.upperBound)&&mayBeNull==e.mayBeNull&&secondary.equals(e.secondary);
    }
    @Override public int hashCode(){return Objects.hash(lineage,upperBound,mayBeNull,secondary,secondaryComplete,identity,suppressionEnabled);}
}
