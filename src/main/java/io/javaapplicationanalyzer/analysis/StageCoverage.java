package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.*;
import java.util.*;

/** Reconcile producer identities with observations, never infer coverage from finding counts. */
final class StageCoverage {
    private StageCoverage(){}
    static AnalysisCoverage.Entry discovery(Inventory input){
        long problems=input.diagnostics.stream().filter(StageCoverage::incomplete).count();
        Inventory.DiscoveryProof proof=input.discoveryProof;
        if(proof==null)return entry(AnalysisCoverage.Stage.DISCOVERY,problems>0?AnalysisCoverage.State.PARTIAL:AnalysisCoverage.State.NOT_PROVEN,null,input.files.size(),problems,"files","INVENTORY_WITHOUT_TRAVERSAL_EVIDENCE");
        Set<String> observed=new HashSet<>();long mismatches=0;
        for(SourceFile file:input.files){if(!observed.add(file.relativePath)||!proof.candidates.contains(file.relativePath))mismatches++;}
        long missing=proof.candidates.stream().filter(path->!observed.contains(path)).count();
        // A size diagnostic and its missing candidate may describe the same event.
        long unresolved=Math.max(problems,missing)+mismatches;
        Long expected=proof.traversalComplete?(long)proof.candidates.size():null;
        AnalysisCoverage.State state=!proof.traversalComplete||unresolved>0||expected==null||expected.longValue()!=input.files.size()?AnalysisCoverage.State.PARTIAL:AnalysisCoverage.State.COMPLETE;
        return entry(AnalysisCoverage.Stage.DISCOVERY,state,expected,input.files.size(),unresolved,"files",proof.traversalComplete?"DISCOVERY_CANDIDATES_RECONCILED":"DISCOVERY_TRAVERSAL_INCOMPLETE");
    }
    /** The independent declaration index supplies method identities, not the body producer.
     * A bounded visit alone is not proof. A separately verified closed static scope excludes omitted initializers and external effects. */
    static AnalysisCoverage.Entry bodies(List<SymbolFact> symbols,List<BodyCoverageFact> bodies,boolean indexComplete){
        return bodies(symbols,bodies,indexComplete,false);
    }
    static AnalysisCoverage.Entry bodies(List<SymbolFact> symbols,List<BodyCoverageFact> bodies,boolean indexComplete,boolean closedStaticScope){
        Set<String> expected=new HashSet<>(),observed=new HashSet<>();long unresolved=0;
        for(SymbolFact symbol:symbols)if(symbol.kind==SymbolFact.Kind.METHOD||symbol.kind==SymbolFact.Kind.CONSTRUCTOR){if(!expected.add(symbol.id))unresolved++;}
        for(BodyCoverageFact body:bodies){if(!observed.add(body.symbolId)||!expected.contains(body.symbolId)||(body.body==BodyCoverageFact.State.UNRESOLVED||body.declaration==BodyCoverageFact.State.UNRESOLVED))unresolved++;}
        for(String id:expected)if(!observed.contains(id))unresolved++;
        return entry(AnalysisCoverage.Stage.BODY,unresolved>0||!indexComplete?AnalysisCoverage.State.PARTIAL:expected.isEmpty()||closedStaticScope?AnalysisCoverage.State.COMPLETE:AnalysisCoverage.State.NOT_PROVEN,indexComplete?(long)expected.size():null,bodies.size(),unresolved,"bodyDeclarations",indexComplete?(expected.isEmpty()?"NO_DECLARED_METHODS":closedStaticScope?"CLOSED_STATIC_BODY_SCOPE_RECONCILED":"INDEXED_METHODS_RECONCILED_BOUNDED_PROOF"):"DECLARATION_SCOPE_INCOMPLETE");
    }
    /** Configuration inputs from discovery, not findings. Successful static parsing
     * never establishes effective profile, environment or override semantics. */
    static AnalysisCoverage.Entry configFiles(Inventory input,List<String> parsed,Set<String> partial){
        Set<String> expected=new HashSet<>(),observed=new HashSet<>();long unresolved=0;
        for(SourceFile file:input.files)if(file.kind.equals("CONFIG")){
            if(!expected.add(file.relativePath))unresolved++;
        }
        for(String path:parsed)if(!observed.add(path)||!expected.contains(path))unresolved++;
        for(String path:expected)if(!observed.contains(path)||partial.contains(path))unresolved++;
        boolean scopeKnown=discovery(input).state==AnalysisCoverage.State.COMPLETE;
        return entry(AnalysisCoverage.Stage.CONFIG,unresolved>0||!scopeKnown?AnalysisCoverage.State.PARTIAL:expected.isEmpty()?AnalysisCoverage.State.COMPLETE:AnalysisCoverage.State.NOT_PROVEN,
                scopeKnown?(long)expected.size():null,parsed.size(),unresolved,"configFiles",scopeKnown?(expected.isEmpty()?"NO_CONFIG_INPUTS":"STATIC_CONFIG_FILES_RECONCILED_EFFECTIVE_PROFILE_NOT_PROVEN"):"CONFIG_DISCOVERY_SCOPE_INCOMPLETE");
    }
    /** Reconcile the SQL producer's declaration IDs with its actual visits. The
     * raw parser proof is independent of policy enablement or finding count. */
    static AnalysisCoverage.Entry sqlDeclarations(RuleScopeProof proof,List<SemanticEntry> rows,boolean inputComplete){
        Set<String> expected=proof.expectedSiteIds,observed=new HashSet<>(),unresolved=new HashSet<>();long mismatches=0;
        for(SemanticEntry row:rows)for(RuleSiteFact site:row.ruleSites.values())if(site.ruleId.equals(SqlRuleCoverage.UNBOUNDED)){
            if(!expected.contains(site.id)||!observed.add(site.id))mismatches++;
            if(!row.sqlDeclarationComplete)unresolved.add(site.id);
        }
        for(String id:expected)if(!observed.contains(id))unresolved.add(id);
        boolean known=inputComplete&&proof.enumerationComplete;long problems=unresolved.size()+mismatches;
        // Parsed statements alone do not establish SQL execution or all bindings.
        return entry(AnalysisCoverage.Stage.SQL,!known||problems>0?AnalysisCoverage.State.PARTIAL:expected.isEmpty()?AnalysisCoverage.State.COMPLETE:AnalysisCoverage.State.NOT_PROVEN,
                known?(long)expected.size():null,observed.size(),problems,"sqlDeclarationSites",
                known?(expected.isEmpty()?"NO_SQL_DECLARATION_SITES":"SQL_DECLARATIONS_RECONCILED_EXECUTION_NOT_PROVEN"):"SQL_DECLARATION_ENUMERATION_INCOMPLETE");
    }
    private static boolean incomplete(Diagnostic d){return d.confidence==Confidence.PARTIAL||d.confidence==Confidence.UNRESOLVED||d.confidence==Confidence.UNSUPPORTED;}
    private static AnalysisCoverage.Entry entry(AnalysisCoverage.Stage stage,AnalysisCoverage.State state,Long expected,long observed,long unresolved,String unit,String reason){return new AnalysisCoverage.Entry(stage,state,expected,observed,unresolved,unit,reason);}
}
