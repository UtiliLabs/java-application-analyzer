package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.BuildInfo;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.report.RequestProjection;
import java.time.LocalDate;
import java.util.*;

/** 분석 원본을 변경하지 않고 정책, 관계, 테스트 계획 및 실행 상태를 한 번만 준비한다. */
public final class AnalysisSnapshot {
    private static final String NOTICE="부분 분석 · 미확인 항목의 진단과 근거를 확인하세요.";
    private final SemanticGraph graph;
    private final RequestProjection.Publication output;
    public final List<Diagnostic> diagnostics;
    public final List<SymbolFact> symbols;
    public final List<BodyCoverageFact> bodyCoverage;
    /** 기존 공개 API용 출력 투영이다. 분석은 요청 형식에 의존하지 않는다. */
    public final List<io.javaapplicationanalyzer.request.PostmanSamples.Request> requests;
    public final AnalysisCoverage ledger;
    public final Map<String,Object> coverage;
    public final Map<SourceFile.Scope,Long> javaFilesByScope;
    public final String settingsSha256;
    public List<Row> projectRows(){return graph.project(output::apply);}
    public final boolean policyFailed;
    public final Map<String,Object> policySummary;
    public final AnalysisOutcome outcome;
    public final ImpactIndex.Result impact;
    public final String notice;
    private AnalysisSnapshot(List<SemanticEntry> rows,List<Diagnostic> diagnostics,boolean policyFailed,Map<String,Object> policySummary,AnalysisOutcome outcome,ImpactIndex.Result impact,String notice,SemanticResult result,AnalysisCoverage ledger,Settings settings,
            List<io.javaapplicationanalyzer.request.PostmanSamples.Request> legacyRequests,Inventory inventory){
        graph=new SemanticGraph(rows);this.diagnostics=FrozenValues.list(diagnostics);this.policyFailed=policyFailed;this.policySummary=FrozenValues.jsonMap(policySummary);this.outcome=outcome;this.impact=impact;this.notice=notice;
        symbols=FrozenValues.list(result.symbols());bodyCoverage=FrozenValues.list(result.bodyCoverage());
        output=new RequestProjection.Publication(graph::syntheticRequests);
        requests=legacyRequests==null?output.requests():FrozenValues.list(legacyRequests);
        this.ledger=ledger;this.coverage=ledger.json();settingsSha256=settings.fingerprint();
        Map<SourceFile.Scope,Long> files=new EnumMap<>(SourceFile.Scope.class);
        for(SourceFile file:inventory.files)if(file.kind.equals("JAVA"))files.merge(file.scope,1L,Long::sum);
        javaFilesByScope=FrozenValues.map(files);
    }
    /** 날짜를 입력으로 고정해 자정 경계에서도 하나의 정책 평가를 모든 산출물에 사용한다. */
    public static AnalysisSnapshot prepare(AnalysisResult inventory,JavaSourceAnalyzer.Result javaResult,Settings settings,LocalDate policyDate){
        return prepareSemantic(inventory,javaResult.semantic(new LegacyRowBridge()),settings,policyDate,javaResult.requests);
    }
    static AnalysisSnapshot prepareSemantic(AnalysisResult inventory,SemanticResult javaResult,Settings settings,LocalDate policyDate){
        return prepareSemantic(inventory,javaResult,settings,policyDate,null);
    }
    private static AnalysisSnapshot prepareSemantic(AnalysisResult inventory,SemanticResult javaResult,Settings settings,LocalDate policyDate,
            List<io.javaapplicationanalyzer.request.PostmanSamples.Request> legacyRequests){
        List<SemanticEntry> all=new ArrayList<>(javaResult.rows);
        // 신규 SQL 분석 행의 동일 Mapper 선언은 별도 XML 선언 행으로 중복하지 않는다.
        Set<String> sqlSources=new HashSet<>();
        for(SemanticEntry row:all)if(row.domain==SemanticEntry.Domain.SQL&&!row.sqlDeclaration.file.isEmpty())sqlSources.add(row.sqlDeclaration.file);
        for(AnalysisResult.Declaration d:inventory.declarations){if(sqlSources.contains(d.path)&&Arrays.asList("MAPPER_SELECT","MAPPER_INSERT","MAPPER_UPDATE","MAPPER_DELETE").contains(d.kind))continue;SemanticEntry row=new SemanticEntry(d.id,"UNLINKED","DB·SQL");row.put("SQL",d.kind+" 선언 / SQL 본문 해석 미지원");row.put("EVIDENCE",d.path+":"+d.line);row.confidence(Confidence.PARTIAL);row.put("DIAGNOSTICS","Mapper 선언만 확인; 관련 API 미해결");all.add(row);}
        List<Diagnostic> ds=new ArrayList<>(inventory.diagnostics);ds.addAll(javaResult.diagnostics);
        for(Diagnostic d:ds){SemanticEntry row=new SemanticEntry(StableId.of("DIAG",d.code,d.path,d.reason),"DIAGNOSTIC","분석 진단");row.put("DIAGNOSTICS",d.code+" / "+d.path+" / "+d.reason+" / "+d.action);row.confidence(d.confidence);all.add(row);}
        SemanticEntry project=new SemanticEntry("PROJECT","PROJECT","분석 진단");project.put("COVERAGE","발견 파일 "+inventory.inventory.files.size()+" / Java 구문 성공 "+javaResult.parsed+" / Java 구문 실패 "+javaResult.failed+" / 제외 "+inventory.inventory.excluded);project.confidence(Confidence.PARTIAL);project.put("VERSION",BuildInfo.label());project.put("POLICY",settings.summary());for(Map.Entry<String,String> choice:settings.encodingDecisions().entrySet())project.add("COVERAGE","문자셋 후보 / "+choice.getKey()+" / "+choice.getValue());for(RuleObservationFact observation:javaResult.ruleObservations())project.ruleObservations.put(observation.id,observation);for(RuleSiteFact site:javaResult.ruleSites())project.ruleSites.merge(site.id,site,RuleSiteFact::merge);all.add(project);
        boolean policyFailed=false;
        List<SecurityRules.PolicyDecision> decisions=new ArrayList<>();
        for(SemanticEntry row:all){decisions.addAll(SecurityRules.policy(row,settings,policyDate));SecurityRules.summarize(row);if(row.kind==SemanticEntry.Kind.API||row.kind==SemanticEntry.Kind.ENTRY||row.kind==SemanticEntry.Kind.UNLINKED)SecurityRules.evaluations(row,settings);policyFailed|=SecurityRules.policyFailed(row,settings.failOn);}
        SecurityRules.evaluations(project,all,settings,javaResult.ruleScopeProofs);
        Map<String,Object> policySummary=PolicyAudit.summarize(decisions,settings,policyDate,project);
        // 공개 스키마의 기존 집계 키를 유지하고 독립 생산자의 미확정 근거만 집계한다.
        long unresolvedSemantics=all.stream().filter(r->r.kind==SemanticEntry.Kind.SPEC_ONLY||r.originPathsIncomplete
                ||r.originFlowIncomplete||r.mapperTraceIncomplete).count();
        long unresolvedBodies=javaResult.bodyCoverage().stream().filter(f->f.body==BodyCoverageFact.State.UNRESOLVED||f.declaration==BodyCoverageFact.State.UNRESOLVED).count();
        AnalysisCoverage ledger=coverage(inventory,javaResult,all,project,ds,unresolvedSemantics,unresolvedBodies,settings);
        AnalysisOutcome outcome=AnalysisOutcome.resolve(ds,!ledger.wholeScopeProof(),policyFailed);
        boolean partial=outcome==AnalysisOutcome.PARTIAL;
        String notice=partial?NOTICE:"설정된 분석 범위의 처리 완료 · 정적 근거의 제한은 별도 확인하세요.";
        project.confidence(partial?Confidence.PARTIAL:Confidence.CONFIRMED);
        project.add("POLICY",settings.failOn.isEmpty()?"위험도 실패 정책 미설정":policyFailed?(partial?"활성 확인 결함으로 정책 기준 위반 — 부분 분석 종료 3 우선":"활성 확인 결함으로 정책 기준 위반"):(partial?"정책 기준 위반 확인되지 않음 — 부분 분석으로 정책 통과 판정 금지":"정책 기준 위반 확인되지 않음"));
        ImpactIndex.Result impact=ImpactIndex.buildSemantic(all);
        return new AnalysisSnapshot(all,ds,policyFailed,policySummary,outcome,impact,notice,javaResult,ledger,settings,legacyRequests,inventory.inventory);
    }
    private static AnalysisCoverage.Entry stage(AnalysisCoverage.Stage stage,AnalysisCoverage.State state,Long expected,long observed,long unresolved,String unit,String reason){return new AnalysisCoverage.Entry(stage,state,expected,observed,unresolved,unit,reason);}
    private static AnalysisCoverage coverage(AnalysisResult input,SemanticResult result,List<SemanticEntry> rows,SemanticEntry project,List<Diagnostic> diagnostics,long legacy,long unresolvedBodies,Settings settings){
        List<AnalysisCoverage.Entry> stages=new ArrayList<>();
        long javaFiles=input.inventory.files.stream().filter(f->f.kind.equals("JAVA")).count();
        AnalysisCoverage.Entry discovery=StageCoverage.discovery(input.inventory);stages.add(discovery);
        long parsed=(long)result.parsed+result.failed;
        stages.add(stage(AnalysisCoverage.Stage.JAVA_PARSE,result.failed==0&&parsed==javaFiles?AnalysisCoverage.State.COMPLETE:AnalysisCoverage.State.PARTIAL,javaFiles,parsed,Math.max(result.failed,javaFiles-result.parsed),"files","PARSE_ONLY"));
        long unresolvedDecl=result.bodyCoverage().stream().filter(x->x.declaration==BodyCoverageFact.State.UNRESOLVED).count();
        stages.add(result.declarationCoverage!=null?result.declarationCoverage:stage(AnalysisCoverage.Stage.DECLARATION,unresolvedDecl>0?AnalysisCoverage.State.PARTIAL:AnalysisCoverage.State.NOT_PROVEN,null,result.symbols().size(),unresolvedDecl,"symbols","NO_DECLARATION_CENSUS"));
        boolean indexComplete=result.declarationCoverage!=null&&result.declarationCoverage.state==AnalysisCoverage.State.COMPLETE&&discovery.state==AnalysisCoverage.State.COMPLETE&&result.failed==0&&parsed==javaFiles
                &&diagnostics.stream().noneMatch(d->Arrays.asList("JAVA_AST_UNSUPPORTED","JAVA_PARSE","JAVA_TOTAL_LIMIT","SYMBOL_COLLISION","INNER_TYPE_PARTIAL","JAVA_UNIT_COVERAGE").contains(d.code));
        stages.add(StageCoverage.bodies(result.symbols(),result.bodyCoverage(),indexComplete,result.closedStaticScope));
        Set<String> calls=new HashSet<>(),flows=new HashSet<>(),sql=new HashSet<>();for(SemanticEntry row:rows){for(CallFact c:row.callFacts)calls.add(c.id);for(JavaSourceAnalyzer.FlowFact f:row.flowFacts)flows.add(f.id);if(!row.sqlFacts.isEmpty())sql.add(row.id);}
        stages.add(result.callCoverage!=null?result.callCoverage:stage(AnalysisCoverage.Stage.CALL,AnalysisCoverage.State.NOT_PROVEN,null,calls.size(),0,"callEdges","NO_CALL_PRODUCER_EVIDENCE"));
        stages.add(result.flowCoverage!=null?result.flowCoverage:stage(AnalysisCoverage.Stage.FLOW,AnalysisCoverage.State.NOT_PROVEN,null,flows.size(),0,"flowFacts","NO_FLOW_PRODUCER_EVIDENCE"));
        stages.add(result.sqlCoverage!=null?result.sqlCoverage:stage(AnalysisCoverage.Stage.SQL,AnalysisCoverage.State.NOT_PROVEN,null,sql.size(),0,"sqlRecords","NO_SQL_PRODUCER_EVIDENCE"));
        long configFiles=input.inventory.files.stream().filter(f->f.kind.equals("CONFIG")).count();
        stages.add(result.configCoverage!=null?result.configCoverage:stage(AnalysisCoverage.Stage.CONFIG,AnalysisCoverage.State.NOT_PROVEN,null,0,configFiles,"configFiles","NO_CONFIG_PRODUCER_EVIDENCE"));
        // The catalog, not the number of emitted evaluations, is the independent rule denominator.
        Set<String> expectedRules=SecurityRules.catalogIds(settings), observedRules=new HashSet<>();
        long unresolvedRules=0;
        for(RuleEvaluationFact evaluation:project.ruleEvaluations){
            if(!observedRules.add(evaluation.ruleId)||!expectedRules.contains(evaluation.ruleId)
                    ||(settings.enabled(evaluation.ruleId)?evaluation.coverage!=RuleEvaluationFact.Coverage.COMPLETE:evaluation.coverage!=RuleEvaluationFact.Coverage.DISABLED))unresolvedRules++;
        }
        for(String expected:expectedRules)if(!observedRules.contains(expected))unresolvedRules++;
        stages.add(stage(AnalysisCoverage.Stage.RULE,unresolvedRules>0?AnalysisCoverage.State.PARTIAL:AnalysisCoverage.State.COMPLETE,(long)expectedRules.size(),project.ruleEvaluations.size(),unresolvedRules,"ruleEvaluations","INDEPENDENT_RULE_SCOPE_AND_SITE_EVIDENCE"));
        stages.add(stage(AnalysisCoverage.Stage.POLICY,AnalysisCoverage.State.COMPLETE,(long)rows.size(),rows.size(),0,"records","POLICY_FOR_COLLECTED_RECORDS_ONLY"));
        boolean staticProjection=result.closedStaticScope&&indexComplete&&unresolvedRules==0
                &&input.inventory.files.stream().allMatch(f->f.kind.equals("JAVA")||SourceScanner.ANALYZER_CONFIG.equals(f.kind))
                &&stages.stream().allMatch(e->e.state==AnalysisCoverage.State.COMPLETE)
                &&StaticProjectionCoverage.reconcile(result,rows);
        stages.add(stage(AnalysisCoverage.Stage.LEGACY_COMPATIBILITY,legacy>0?AnalysisCoverage.State.PARTIAL:staticProjection?AnalysisCoverage.State.COMPLETE:AnalysisCoverage.State.NOT_PROVEN,(long)rows.size(),rows.size(),legacy,"records",staticProjection?"STATIC_TYPED_RECORDS_RECONCILED":"SEMANTIC_SCOPE_UNRECONCILED"));
        stages.add(stage(AnalysisCoverage.Stage.PUBLICATION,AnalysisCoverage.State.NOT_RUN,null,0,0,"files","SNAPSHOT_PRECEDES_PUBLICATION"));
        return new AnalysisCoverage(input.inventory.files.size(),input.inventory.excluded,result.parsed,result.failed,result.bodyCoverage().size(),unresolvedBodies,legacy,diagnostics.stream().filter(AnalysisSnapshot::incomplete).count(),stages);
    }
    private static boolean incomplete(Diagnostic d){return d.confidence==Confidence.PARTIAL||d.confidence==Confidence.UNRESOLVED||d.confidence==Confidence.UNSUPPORTED;}

}
