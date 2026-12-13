package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.report.RequestProjection;
import io.javaapplicationanalyzer.request.PostmanSamples;
import java.util.*;

/** Public legacy API adapter. The production engine never constructs these mutable report rows. */
final class LegacyRowBridge {
    private final IdentityHashMap<Row,SemanticEntry> imported=new IdentityHashMap<>();
    private final IdentityHashMap<SemanticEntry,Row> exported=new IdentityHashMap<>();
    private final List<Row> pendingImport=new ArrayList<>();
    private final List<SemanticEntry> pendingExport=new ArrayList<>();
    private final Map<SemanticEntry,PostmanSamples.Request> requests=new LinkedHashMap<>();
    private int importedCount,exportedCount;

    private SemanticEntry shell(Row row){
        SemanticEntry result=imported.get(row);
        if(result==null){
            result=new SemanticEntry(row.get("ENTRY_ID"),row.get("ROW_TYPE"),row.sheet,row.finding);
            imported.put(row,result);exported.put(result,row);pendingImport.add(row);pendingExport.add(result);
        }
        return result;
    }
    List<SemanticEntry> importRows(Collection<Row> rows){
        List<SemanticEntry> result=new ArrayList<>();
        for(Row row:rows)result.add(shell(row));
        while(importedCount<pendingImport.size()){
            Row row=pendingImport.get(importedCount++);SemanticEntry entry=imported.get(row);
            copyData(row,entry);
            row.issueRecords.forEach((k,v)->entry.issueRecords.put(k,shell(v)));
            row.relatedSql.forEach((k,v)->entry.relatedSql.put(k,shell(v)));
        }
        return result;
    }
    SemanticEntry importRow(Row row){return importRows(Collections.singletonList(row)).get(0);}
    private Row outputShell(SemanticEntry entry){
        Row row=exported.get(entry);
        if(row==null){
            row=new Row(entry.get(SemanticEntry.Property.ENTRY_ID),entry.get(SemanticEntry.Property.ROW_TYPE),entry.domainLabel(),entry.finding);
            exported.put(entry,row);pendingExport.add(entry);
        }
        return row;
    }
    List<Row> exportRows(Collection<SemanticEntry> entries){
        List<Row> result=new ArrayList<>();for(SemanticEntry entry:entries)result.add(outputShell(entry));sync();return result;
    }
    Row exportRow(SemanticEntry entry){return exportRows(Collections.singletonList(entry)).get(0);}
    Collection<PostmanSamples.Request> requests(){return requests.values();}
    /** Synchronize only at an explicitly requested mutable compatibility API. */
    void sync(){
        exportedCount=0;
        while(exportedCount<pendingExport.size()){
            SemanticEntry entry=pendingExport.get(exportedCount++);Row row=exported.get(entry);
            SemanticGraph.copyData(entry,row);
            RequestProjection projection=entry.syntheticRequest==null?null:new RequestProjection(entry.syntheticRequest);
            if(projection!=null&&projection.postman==null){
                row.remove("CURL");
                row.remove("POSTMAN_ID");
                requests.remove(entry);
            }
            RequestProjection.applySamples(row,projection);
            if(projection!=null&&projection.postman!=null)requests.put(entry,projection.postman);
            row.issueRecords.clear();entry.issueRecords.forEach((k,v)->row.issueRecords.put(k,outputShell(v)));
            row.relatedSql.clear();entry.relatedSql.forEach((k,v)->row.relatedSql.put(k,outputShell(v)));
        }
    }
    private static void copyData(Row source,SemanticEntry target){
        target.resetImported();
        target.evidenceFiles.addAll(source.evidenceFiles);
        for(String key:source.cells.keySet())target.importProperty(key,source.items(key));
        // 외부 호출자가 만든 레거시 입력을 호환 경계에서 한 번 변환한다.
        String confidence=source.get("CONFIDENCE");
        for(io.javaapplicationanalyzer.model.Confidence value:io.javaapplicationanalyzer.model.Confidence.values()){
            if(confidence.equals(value.name())||confidence.startsWith(value.name()+" ")){
                target.confidence=value;
                break;
            }
        }
        source.mapperScopes.forEach((k,v)->target.mapperScopes.put(k,new TreeSet<>(v)));
        target.specParameters.addAll(source.specParameters);
        target.requestStructure=source.requestStructure;target.responseStructure=source.responseStructure;
        target.sourceModule=source.sourceModule;
        target.sourceScope=source.sourceScope;
        target.sqlMethodKey=source.sqlMethodKey;
        target.sqlLinkName=source.sqlLinkName;
        target.entryMethodKey=source.entryMethodKey;
        target.activeFindingSeverity=source.activeFindingSeverity;
        target.consumesMedia=source.consumesMedia;
        target.bodyRequired=source.bodyRequired;
        target.apiBoundary=source.apiBoundary;
        target.specBody=source.specBody;
        target.jsonConsumes=source.jsonConsumes;
        target.jsonProduces=source.jsonProduces;
        target.htmlProduces=source.htmlProduces;
        target.sqlDeclaration=source.sqlDeclaration;
        target.requestPayload=source.requestPayload;
        target.fieldFacts.addAll(source.fieldFacts);
        target.mapperCandidates.addAll(source.mapperCandidates);
        target.methodCandidates.addAll(source.methodCandidates);
        target.reachableMethods.putAll(source.reachableMethods);
        target.entryMethodId=source.entryMethodId;
        target.issueIds.addAll(source.issueIds);
        target.mapperInputs.addAll(source.mapperInputs);
        target.jdbcArguments.addAll(source.jdbcArguments);
        target.reachedSql.addAll(source.reachedSql);
        target.reachedContracts.addAll(source.reachedContracts);
        target.sqlCalls.putAll(source.sqlCalls);
        target.sqlCallSite=source.sqlCallSite;
        target.originPathsIncomplete=source.originPathsIncomplete;
        target.originFlowIncomplete=source.originFlowIncomplete;
        target.mapperTraceIncomplete=source.mapperTraceIncomplete;
        target.routeConditions.addAll(source.routeConditions);
        target.specSecurity=source.specSecurity;
        target.specDeclarations.addAll(source.specDeclarations);
        target.sqlBindings.addAll(source.sqlBindings);
        target.sqlFacts.addAll(source.sqlFacts);
        target.analysisDiagnostics.addAll(source.analysisDiagnostics);
        target.flowFacts.addAll(source.flowFacts);
        target.dispatchFacts.addAll(source.dispatchFacts);
        target.callFacts.addAll(source.callFacts);
        target.sourceStatuses.addAll(source.sourceStatuses);
        target.relatedAccess.putAll(source.relatedAccess);
        target.ruleObservations.putAll(source.ruleObservations);
        target.ruleSites.putAll(source.ruleSites);
        target.policyDecisions=new ArrayList<>(source.policyDecisions);
        target.ruleEvaluations=new ArrayList<>(source.ruleEvaluations);
    }
}
