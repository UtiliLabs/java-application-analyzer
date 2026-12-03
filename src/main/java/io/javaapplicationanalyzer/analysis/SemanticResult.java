package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.*;
import java.util.*;

/** Run-owned result of semantic producers, before policy evaluation and publication. */
final class SemanticResult {
    final List<SemanticEntry> rows=new ArrayList<>(),sqlRows=new ArrayList<>();
    final List<Diagnostic> diagnostics=new ArrayList<>();
    int parsed,failed;
    boolean closedStaticScope;
    AnalysisCoverage.Entry declarationCoverage,callCoverage,configCoverage,flowCoverage,sqlCoverage;
    ObjectAccessRuleCoverage objectAccessCoverage;
    List<SymbolFact> symbols=Collections.emptyList();
    List<BodyCoverageFact> bodyCoverage=Collections.emptyList();
    List<RuleObservationFact> ruleObservations=Collections.emptyList();
    List<RuleSiteFact> ruleSites=Collections.emptyList();
    Map<String,RuleScopeProof> ruleScopeProofs=Collections.emptyMap();
    List<SymbolFact> symbols(){return symbols;}
    List<BodyCoverageFact> bodyCoverage(){return bodyCoverage;}
    List<RuleObservationFact> ruleObservations(){return ruleObservations;}
    List<RuleSiteFact> ruleSites(){return ruleSites;}
}
