package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.*;
import java.util.*;

/** 제한된 정적 선언 범위의 출력 행이 원본 규칙·정책 사실과 일치하는지 대조한다.
 * 일반 API/SQL/흐름 및 미확정 호환 행에는 이 증명을 적용하지 않는다. */
final class StaticProjectionCoverage {
    private StaticProjectionCoverage(){}
    static boolean reconcile(SemanticResult result,List<SemanticEntry> rows){
        Map<String,SymbolFact> symbols=new HashMap<>();
        for(SymbolFact s:result.symbols())if(symbols.put(s.id,s)!=null)return false;
        // 규칙별 평가된 실제 선언을 한 번 색인한다. 표시 문자열이나 탐지 수를 근거로 하지 않는다.
        Set<List<String>> evaluated=new HashSet<>();
        for(RuleSiteFact site:result.ruleSites()){
            RuleScopeProof proof=result.ruleScopeProofs.get(site.ruleId);
            if(site.state!=RuleSiteFact.State.EVALUATED||proof==null||!proof.enumerationComplete||!proof.expectedSiteIds.contains(site.id))continue;
            SymbolFact method=symbols.get(site.symbolId);
            if(method==null||method.kind!=SymbolFact.Kind.METHOD&&method.kind!=SymbolFact.Kind.CONSTRUCTOR)continue;
            SymbolFact owner=symbols.get(method.ownerId);
            if(owner!=null&&owner.kind==SymbolFact.Kind.TYPE)evaluated.add(Arrays.asList(site.ruleId,method.file,owner.declaredType,method.signature));
        }
        Set<String> expectedFindings=new HashSet<>(),observedFindings=new HashSet<>();
        for(SemanticEntry source:result.rows)if(source.finding!=null&&!expectedFindings.add(source.finding.id))return false;
        Set<String> ids=new HashSet<>();
        for(SemanticEntry row:rows){
            String id=row.id;
            if(id.isEmpty()||!ids.add(id))return false;
            if(row.domain==SemanticEntry.Domain.DIAGNOSTIC&&row.kind==SemanticEntry.Kind.PROJECT
                    &&(id.equals("PROJECT")||id.equals(StableId.of("MODULE","."))))continue;
            FindingFact f=row.finding;
            if(row.domain!=SemanticEntry.Domain.SECURITY||row.kind!=SemanticEntry.Kind.UNLINKED
                    ||f==null||!f.id.equals(id)||!f.confirmed||!f.sqlId.isEmpty()||row.originFlowIncomplete
                    ||!row.flowFacts.isEmpty()||!row.callFacts.isEmpty()||!row.fieldFacts.isEmpty()||!row.sqlFacts.isEmpty()
                    ||!row.relatedSql.isEmpty()||!row.issueRecords.isEmpty()||row.policyDecisions.size()!=1)return false;
            SecurityRules.PolicyDecision d=row.policyDecisions.get(0);
            if(!d.findingId.equals(id)||!d.scopeId.equals(id)||!d.confirmed)return false;
            if(!evaluated.contains(Arrays.asList(f.rule,f.scope.file,f.scope.className,f.scope.methodSignature)))return false;
            observedFindings.add(id);
        }
        return ids.contains("PROJECT")&&expectedFindings.equals(observedFindings);
    }
}
