package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.*;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.request.*;
import java.util.*;

/** Immutable semantic graph, including ID-indexed shared relationships. Output is a fresh legacy projection. */
final class SemanticGraph {
    private final List<FrozenEntry> entries;
    private final List<Integer> roots;
    SemanticGraph(Collection<SemanticEntry> source){
        IdentityHashMap<SemanticEntry,Integer> index=new IdentityHashMap<>();
        List<SemanticEntry> pending=new ArrayList<>();List<Integer> ids=new ArrayList<>();
        for(SemanticEntry entry:source)ids.add(index(entry,index,pending));
        List<FrozenEntry> frozen=new ArrayList<>();
        for(int i=0;i<pending.size();i++)frozen.add(new FrozenEntry(pending.get(i),index,pending));
        entries=FrozenValues.list(frozen);roots=FrozenValues.list(ids);
    }
    private static int index(SemanticEntry entry,IdentityHashMap<SemanticEntry,Integer> index,List<SemanticEntry> pending){
        Integer id=index.get(entry);if(id==null){id=pending.size();pending.add(entry);index.put(entry,id);}return id;
    }
    private static Map<String,Integer> edges(Map<String,SemanticEntry> source,IdentityHashMap<SemanticEntry,Integer> index,List<SemanticEntry> pending){
        Map<String,Integer> result=new LinkedHashMap<>();
        for(Map.Entry<String,SemanticEntry> e:source.entrySet())result.put(e.getKey(),index(e.getValue(),index,pending));return FrozenValues.map(result);
    }
    List<Row> project(){return project(row->{});}
    List<Row> project(java.util.function.Consumer<Row> projection){
        List<Row> rows=new ArrayList<>();
        for(FrozenEntry entry:entries){
            Row row=entry.project();
            projection.accept(row);
            rows.add(row);
        }
        for(int i=0;i<entries.size();i++){
            FrozenEntry entry=entries.get(i);Row row=rows.get(i);
            entry.issues.forEach((k,v)->row.issueRecords.put(k,rows.get(v)));
            entry.sql.forEach((k,v)->row.relatedSql.put(k,rows.get(v)));
        }
        List<Row> result=new ArrayList<>();for(int id:roots)result.add(rows.get(id));return result;
    }
    List<SyntheticRequest> syntheticRequests(){
        List<SyntheticRequest> requests=new ArrayList<>();
        for(int root:roots){
            SyntheticRequest request=entries.get(root).syntheticRequest;
            if(request!=null)requests.add(request);
        }
        return requests;
    }
    /** Used only by the public mutable Row compatibility adapter. */
    static void copyData(SemanticEntry source,Row target){
        FrozenEntry entry=new FrozenEntry(source,new IdentityHashMap<>(),new ArrayList<>());
        entry.apply(target);
    }
    static final class FrozenEntry {
        private final Map<SemanticEntry.Property,List<String>> properties;
        private final Map<String,List<String>> extensions;
        private final List<String> order;
        private final Set<String> evidenceFiles;
        private final Map<String,Set<String>> mapperScopes;
        private final String sheet;
        private final FindingFact finding;
        private final Map<String,Integer> issues,sql;
        private final List<Map<String,Object>> specParameters;
        private final Object requestStructure,responseStructure;
        private final String sourceModule,sqlMethodKey,sqlLinkName,entryMethodKey,activeFindingSeverity,consumesMedia,bodyRequired;
        private final SourceFile.Scope sourceScope;
        private final boolean specBody,jsonConsumes,jsonProduces,htmlProduces;
        private final FindingScope sqlDeclaration;
        private final RequestPayload requestPayload;
        private final io.javaapplicationanalyzer.request.SyntheticRequest syntheticRequest;
        private final List<FieldFact> fieldFacts;
        private final ApiBoundary apiBoundary;
        private final Set<String> mapperCandidates,methodCandidates,issueIds;
        private final Map<String,MethodReference> reachableMethods;
        private final String entryMethodId;
        private final Map<String,String> relatedAccess;
        private final List<MapperInput> mapperInputs;
        private final List<JdbcArgumentFact> jdbcArguments;
        private final Set<String> reachedSql,reachedContracts;
        private final Map<String,SqlCallFact> sqlCalls;
        private final boolean sqlCallSite;
        private final boolean originPathsIncomplete,originFlowIncomplete,mapperTraceIncomplete;
        private final List<RouteCondition> routeConditions;
        private final SpecSecurity specSecurity;
        private final List<SpecOperationFact> specDeclarations;
        private final List<SqlBinding> sqlBindings;
        private final List<SqlFact> sqlFacts;
        private final List<Diagnostic> analysisDiagnostics;
        private final List<FlowFact> flowFacts;
        private final int javaFlowFactCount;
        private final List<DispatchFact> dispatchFacts;
        private final List<CallFact> callFacts;
        private final List<SecurityRules.PolicyDecision> policyDecisions;
        private final List<RuleEvaluationFact> ruleEvaluations;
        private final Map<String,RuleObservationFact> ruleObservations;
        private final Map<String,RuleSiteFact> ruleSites;
        private final Set<Integer> sourceStatuses;
        FrozenEntry(SemanticEntry source,IdentityHashMap<SemanticEntry,Integer> index,List<SemanticEntry> pending){
            properties=source.freezeProperties();extensions=source.freezeExtensions();order=source.freezeOrder();sheet=source.domainLabel();finding=source.finding;
            evidenceFiles=FrozenValues.set(source.evidenceFiles);
            Map<String,Set<String>> ms=new TreeMap<>();source.mapperScopes.forEach((k,v)->ms.put(k,FrozenValues.set(v)));mapperScopes=FrozenValues.map(ms);
            issues=SemanticGraph.edges(source.issueRecords,index,pending);sql=SemanticGraph.edges(source.relatedSql,index,pending);
            List<Map<String,Object>> params=new ArrayList<>();for(Map<String,Object> v:source.specParameters)params.add(FrozenValues.jsonMap(v));specParameters=FrozenValues.list(params);
            requestStructure=FrozenValues.json(source.requestStructure);responseStructure=FrozenValues.json(source.responseStructure);
            sourceModule=source.sourceModule;
            sourceScope=source.sourceScope;
            sqlMethodKey=source.sqlMethodKey;
            sqlLinkName=source.sqlLinkName;
            entryMethodKey=source.entryMethodKey;
            activeFindingSeverity=source.activeFindingSeverity;
            consumesMedia=source.consumesMedia;
            bodyRequired=source.bodyRequired;
            specBody=source.specBody;
            jsonConsumes=source.jsonConsumes;
            jsonProduces=source.jsonProduces;
            htmlProduces=source.htmlProduces;
            sqlDeclaration=source.sqlDeclaration;
            requestPayload=source.requestPayload;
            syntheticRequest=source.syntheticRequest;
            fieldFacts=FrozenValues.list(source.fieldFacts);
            apiBoundary=source.apiBoundary;
            mapperCandidates=FrozenValues.set(source.mapperCandidates);
            methodCandidates=FrozenValues.set(source.methodCandidates);
            reachableMethods=FrozenValues.map(source.reachableMethods);
            entryMethodId=source.entryMethodId;
            issueIds=FrozenValues.set(source.issueIds);
            relatedAccess=FrozenValues.map(source.relatedAccess);
            mapperInputs=FrozenValues.list(source.mapperInputs);
            jdbcArguments=FrozenValues.list(source.jdbcArguments);
            reachedSql=new LinkedHashSet<>(source.reachedSql);
            reachedContracts=new LinkedHashSet<>(source.reachedContracts);
            sqlCalls=FrozenValues.map(source.sqlCalls);
            sqlCallSite=source.sqlCallSite;
            originPathsIncomplete=source.originPathsIncomplete;
            originFlowIncomplete=source.originFlowIncomplete;
            mapperTraceIncomplete=source.mapperTraceIncomplete;
            routeConditions=FrozenValues.list(source.routeConditions);
            specSecurity=source.specSecurity;
            specDeclarations=FrozenValues.list(source.specDeclarations);
            sqlBindings=FrozenValues.list(source.sqlBindings);
            sqlFacts=FrozenValues.list(source.sqlFacts);
            analysisDiagnostics=FrozenValues.list(source.analysisDiagnostics);
            flowFacts=FrozenValues.list(source.flowFacts);
            javaFlowFactCount=source.javaFlowFactCount;
            dispatchFacts=FrozenValues.list(source.dispatchFacts);
            callFacts=FrozenValues.list(source.callFacts);
            policyDecisions=FrozenValues.list(source.policyDecisions);
            ruleEvaluations=FrozenValues.list(source.ruleEvaluations);
            ruleObservations=FrozenValues.map(source.ruleObservations);
            ruleSites=FrozenValues.map(source.ruleSites);
            sourceStatuses=FrozenValues.set(source.sourceStatuses);
        }
        Row project(){
            Row row=new Row(text(SemanticEntry.Property.ENTRY_ID),text(SemanticEntry.Property.ROW_TYPE),sheet,finding);
            apply(row);return row;
        }
        private String text(SemanticEntry.Property key){List<String> value=properties.get(key);return value==null?"":String.join("\n",value);}
        void apply(Row row){
            row.cells.clear();row.contributions.clear();
            row.evidenceFiles.clear();row.evidenceFiles.addAll(evidenceFiles);
            for(String key:order){
                if(requestStructure!=null&&key.equals("CALL_BODY")||responseStructure!=null&&key.equals("RESPONSE_SAMPLE"))continue;
                List<String> values;
                try{values=properties.get(SemanticEntry.Property.valueOf(key));}
                catch(IllegalArgumentException unknown){values=extensions.get(key);}
                if(values==null)continue;
                if(javaFlowFactCount>0&&key.equals(SemanticEntry.Property.DATA_FLOW.name())){
                    List<String> display=new ArrayList<>(javaFlowFactCount+values.size());
                    for(int i=0;i<javaFlowFactCount;i++)display.add(flowText(flowFacts.get(i)));
                    display.addAll(values);
                    values=display;
                }
                row.cells.put(key,String.join("\n",values));row.contributions.put(key,new ArrayList<>(values));
            }
            row.mapperScopes.clear();mapperScopes.forEach((k,v)->row.mapperScopes.put(k,new TreeSet<>(v)));
            row.specParameters.clear();for(Map<String,Object> param:specParameters)row.specParameters.add(copyMap(param));row.requestStructure=copyStructure(requestStructure);row.responseStructure=copyStructure(responseStructure);
            row.sourceModule=sourceModule;
            row.sourceScope=sourceScope;
            row.sqlMethodKey=sqlMethodKey;
            row.sqlLinkName=sqlLinkName;
            row.entryMethodKey=entryMethodKey;
            row.activeFindingSeverity=activeFindingSeverity;
            row.consumesMedia=consumesMedia;
            row.bodyRequired=bodyRequired;
            row.apiBoundary=apiBoundary;
            row.specBody=specBody;
            row.jsonConsumes=jsonConsumes;
            row.jsonProduces=jsonProduces;
            row.htmlProduces=htmlProduces;
            row.sqlDeclaration=sqlDeclaration;
            row.requestPayload=requestPayload;
            row.syntheticRequest=syntheticRequest;
            row.fieldFacts.clear();row.fieldFacts.addAll(fieldFacts);
            row.mapperCandidates.clear();row.mapperCandidates.addAll(mapperCandidates);
            row.methodCandidates.clear();row.methodCandidates.addAll(methodCandidates);
            row.reachableMethods.clear();row.reachableMethods.putAll(reachableMethods);
            row.entryMethodId=entryMethodId;
            row.issueIds.clear();row.issueIds.addAll(issueIds);
            row.relatedAccess.clear();row.relatedAccess.putAll(relatedAccess);
            row.mapperInputs.clear();row.mapperInputs.addAll(mapperInputs);
            row.jdbcArguments.clear();row.jdbcArguments.addAll(jdbcArguments);
            row.reachedSql.clear();row.reachedSql.addAll(reachedSql);
            row.reachedContracts.clear();row.reachedContracts.addAll(reachedContracts);
            row.sqlCalls.clear();row.sqlCalls.putAll(sqlCalls);
            row.sqlCallSite=sqlCallSite;
            row.originPathsIncomplete=originPathsIncomplete;
            row.originFlowIncomplete=originFlowIncomplete;
            row.mapperTraceIncomplete=mapperTraceIncomplete;
            row.routeConditions.clear();row.routeConditions.addAll(routeConditions);
            row.specSecurity=specSecurity;
            row.specDeclarations.clear();
            row.specDeclarations.addAll(specDeclarations);
            row.sqlBindings.clear();row.sqlBindings.addAll(sqlBindings);
            row.sqlFacts.clear();row.sqlFacts.addAll(sqlFacts);
            row.analysisDiagnostics.clear();row.analysisDiagnostics.addAll(analysisDiagnostics);
            row.flowFacts.clear();row.flowFacts.addAll(flowFacts);
            row.dispatchFacts.clear();row.dispatchFacts.addAll(dispatchFacts);
            row.callFacts.clear();row.callFacts.addAll(callFacts);
            row.policyDecisions=policyDecisions;
            row.ruleEvaluations=ruleEvaluations;
            row.ruleObservations.clear();row.ruleObservations.putAll(ruleObservations);
            row.ruleSites.clear();row.ruleSites.putAll(ruleSites);
            row.sourceStatuses.clear();row.sourceStatuses.addAll(sourceStatuses);
        }

        /** 동일한 흐름 식별자와 근거를 기존 셀 표기 계약에 맞게 변환한다. */
        private static String flowText(FlowFact fact){
            if("null".equals(fact.type))
                return fact.id+" / 값 null → "+fact.destination+" / "+fact.evidence+" / 조건 "+fact.condition;
            String prefix=fact.id+" / 요청 "+fact.source+" → "+fact.destination;
            if(fact.directReference)return prefix+" / 직접 참조 후보; 값·보호 상태 미확인 / "+fact.evidence;
            return prefix+" / "+fact.protection+" / 정적 후보 / "+fact.evidence
                    +(fact.condition.isEmpty()?"":" / 조건 "+fact.condition);
        }
    }

    private static Map<String,Object> copyMap(Map<?,?> value){Map<String,Object> result=new LinkedHashMap<>();for(Map.Entry<?,?> e:value.entrySet())result.put((String)e.getKey(),copyStructure(e.getValue()));return result;}
    private static Object copyStructure(Object value){if(value instanceof Map)return copyMap((Map<?,?>)value);if(value instanceof List){List<Object> result=new ArrayList<>();for(Object item:(List<?>)value)result.add(copyStructure(item));return result;}return value;}
}
