package io.javaapplicationanalyzer.model;

import java.util.*;

/** Per-stage evidence ledger. A processed file or a finding is not a proof of whole-scope analysis. */
public final class AnalysisCoverage {
    public enum Stage { DISCOVERY, JAVA_PARSE, DECLARATION, BODY, CALL, FLOW, SQL, CONFIG, RULE, POLICY, LEGACY_COMPATIBILITY, PUBLICATION }
    public enum State { COMPLETE, PARTIAL, NOT_PROVEN, NOT_RUN }
    public static final class Entry {
        public final Stage stage;
        public final State state;
        public final Long expected;
        public final long observed, unresolved;
        public final String unit, reason;
        public Entry(Stage stage,State state,Long expected,long observed,long unresolved,String unit,String reason){
            if(observed<0||unresolved<0||expected!=null&&expected<0)throw new IllegalArgumentException("coverage counts");
            this.stage=Objects.requireNonNull(stage);this.state=Objects.requireNonNull(state);this.expected=expected;this.observed=observed;this.unresolved=unresolved;this.unit=Objects.requireNonNull(unit);this.reason=Objects.requireNonNull(reason);
        }
    }
    public final int discoveredFiles,excludedFiles,parsedJavaFiles,failedJavaFiles,bodyDeclarations;
    public final long unresolvedBodyOrDeclaration,legacyIncompleteRecords,unresolvedDiagnostics;
    public final List<Entry> stages;
    public AnalysisCoverage(int discovered,int excluded,int parsed,int failed,int bodies,long unresolvedBody,long legacy,long diagnostics,Collection<Entry> stages){
        discoveredFiles=discovered;excludedFiles=excluded;parsedJavaFiles=parsed;failedJavaFiles=failed;bodyDeclarations=bodies;unresolvedBodyOrDeclaration=unresolvedBody;legacyIncompleteRecords=legacy;unresolvedDiagnostics=diagnostics;this.stages=FrozenValues.list(stages);
    }
    /** Explicit failures from the producers, separate from missing stage proofs. */
    public boolean blockingIncomplete(){return failedJavaFiles>0||unresolvedBodyOrDeclaration>0||legacyIncompleteRecords>0||unresolvedDiagnostics>0;}
    /** Scope proof requires every analysis stage, with matching denominators; publication happens later. */
    public boolean wholeScopeProof(){
        EnumSet<Stage> seen=EnumSet.noneOf(Stage.class), proven=EnumSet.noneOf(Stage.class);
        for(Entry e:stages){
            if(!seen.add(e.stage))return false; // conflicting/duplicate stage evidence is not a proof
            if(e.state==State.COMPLETE&&e.expected!=null&&e.expected.longValue()==e.observed&&e.unresolved==0)proven.add(e.stage);
        }
        EnumSet<Stage> required=EnumSet.allOf(Stage.class);required.remove(Stage.PUBLICATION);
        return !blockingIncomplete()&&proven.containsAll(required);
    }
    /** Machine-readable projection; counts with different units must never be summed as a percentage. */
    public Map<String,Object> json(){
        Map<String,Object> out=new LinkedHashMap<>();out.put("discoveredFiles",discoveredFiles);out.put("excludedFiles",excludedFiles);out.put("parsedJavaFiles",parsedJavaFiles);out.put("failedJavaFiles",failedJavaFiles);out.put("bodyDeclarations",bodyDeclarations);out.put("unresolvedBodyOrDeclaration",unresolvedBodyOrDeclaration);out.put("legacyIncompleteRecords",legacyIncompleteRecords);out.put("unresolvedDiagnostics",unresolvedDiagnostics);out.put("wholeScopeProof",wholeScopeProof());
        List<Map<String,Object>> values=new ArrayList<>();for(Entry e:stages){Map<String,Object> row=new LinkedHashMap<>();row.put("stage",e.stage.name());row.put("state",e.state.name());row.put("expected",e.expected);row.put("observed",e.observed);row.put("unresolved",e.unresolved);row.put("unit",e.unit);row.put("reason",e.reason);values.add(row);}out.put("stages",values);return FrozenValues.jsonMap(out);
    }
}
