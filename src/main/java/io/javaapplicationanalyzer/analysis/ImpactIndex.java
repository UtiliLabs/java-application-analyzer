package io.javaapplicationanalyzer.analysis;


import io.javaapplicationanalyzer.model.Confidence;
import io.javaapplicationanalyzer.model.RelationIndex;
import io.javaapplicationanalyzer.model.SqlFact;
import io.javaapplicationanalyzer.model.StableId;
import io.javaapplicationanalyzer.report.Json;
import java.util.*;

/** 기존 분석기의 실제 연결 근거에서 역방향 영향도 인덱스를 생성한다. 미해결 관계를 창작하지 않는다. */
public final class ImpactIndex {
    private ImpactIndex() { }

    /** 정방향 간선과 역방향 조회 결과를 동일한 자료로 반환한다. */
    public static final class Result {
        public final List<Map<String,Object>> relations, reverse;
        private Result(List<Map<String,Object>> relations,List<Map<String,Object>> reverse){
            this.relations=freeze(relations);
            this.reverse=freeze(reverse);
        }
    }

    private static List<Map<String,Object>> freeze(List<Map<String,Object>> rows){List<Map<String,Object>> out=new ArrayList<>();for(Map<String,Object> row:rows)out.add(io.javaapplicationanalyzer.model.FrozenValues.jsonMap(row));return Collections.unmodifiableList(out);}

    /** 대상별 표시명과 실제 간선은 분리하여 동일 식별자를 유지한다. */
    private static final class Target {
        final String id,kind,label;
        Target(String id,String kind,String label){this.id=id;this.kind=kind;this.label=label;}
    }

    /** 직접 선언과 후보 연결을 구별하고 기존 Excel의 컨텍스트 컬럼에 같은 관계를 보존한다. */
    static Result buildSemantic(List<SemanticEntry> rows) {
        Map<String,Target> targets=new TreeMap<>();
        Map<String,SemanticEntry> entries=new TreeMap<>();
        List<RelationIndex.Edge> edges=new ArrayList<>();
        Map<String,String> evidence=new HashMap<>();
        for(SemanticEntry row:rows){
            if(!Arrays.asList("API","ENTRY").contains(row.get("ROW_TYPE")))continue;
            String entry=row.get("ENTRY_ID");
            entries.put(entry,row);
            for(MethodReference method:row.reachableMethods.values()){
                Confidence confidence=method.id.equals(row.entryMethodId)?Confidence.CONFIRMED:Confidence.INFERRED;
                add(edges,targets,evidence,entry,"SOURCE_METHOD",method.id,method.display,method.evidence,confidence);
                add(edges,targets,evidence,entry,"SOURCE_FILE",StableId.of("SOURCE",method.source),method.source,method.evidence,confidence);
            }
            // 후보 구현체를 실제 메서드 호출 관계나 보안 결함 전파로 승격하지 않는다.
            for(JavaSourceAnalyzer.DispatchFact d:row.dispatchFacts)add(edges,targets,evidence,entry,"DISPATCH_CANDIDATE",StableId.of("DISPATCH_TARGET",d.implementation),d.implementation,d.evidence,Confidence.INFERRED);
            for(SemanticEntry sql:row.relatedSql.values()){
                String id=sql.get("ENTRY_ID"), location=sql.get("EVIDENCE");
                add(edges,targets,evidence,entry,"SQL",id,sql.items("SQL").isEmpty()?id:sql.items("SQL").get(0),location,Confidence.INFERRED);
                // DataSource가 확정되지 않은 테이블은 SQL 범위별로 구분한다. 다른 DB의 동명 테이블을 합치지 않는다.
                for(SqlFact fact:sql.sqlFacts)for(SqlFact.TableUse table:fact.tables){
                    if(fact.dataSources.isEmpty()){
                        String label=SqlFactProjection.tableLabel(fact,table);
                        add(edges,targets,evidence,entry,"SQL_TABLE_SCOPE",StableId.of("TABLE_SCOPE",id,label),id+" / "+label,location,Confidence.INFERRED);
                    }else for(SqlFact.DataSource source:fact.dataSources){
                        add(edges,targets,evidence,entry,"SQL_TABLE_SCOPE",SqlFactProjection.tableId(source,table),
                                source.id+" / "+source.name+" / "+table.table,location+" / "+source.evidence,Confidence.INFERRED);
                    }
                }
            }
            // 보안 설정의 실제 정적 연결 후보를 동일 ID로 역추적한다.
            for(Map.Entry<String,String> access:row.relatedAccess.entrySet())add(edges,targets,evidence,entry,"SECURITY_CONFIG",access.getKey(),access.getValue(),access.getValue(),Confidence.INFERRED);
            for(SemanticEntry issue:row.issueRecords.values()){
                // 결함 자체의 확실성과 해당 API에서의 도달 가능성은 별개의 판단이다.
                String id=issue.get("ENTRY_ID");
                add(edges,targets,evidence,entry,"FINDING",id,issue.issueRule,issue.issueLocation,Confidence.INFERRED);
            }
        }
        RelationIndex index=new RelationIndex(edges);
        List<Map<String,Object>> forward=new ArrayList<>(),reverse=new ArrayList<>();
        for(Map.Entry<String,SemanticEntry> item:entries.entrySet()){
            SemanticEntry row=item.getValue();
            for(RelationIndex.Edge edge:index.outgoing(item.getKey())){
                Target target=targets.get(edge.to);String proof=evidence.get(edge.evidenceId);
                if (target == null || proof == null) throw new IllegalStateException("Missing relation target or evidence");
                String text="관계 "+edge.kind+" / "+edge.to+" / "+target.label+" / "+edge.confidence+" / "+edge.evidenceId+" / "+proof;
                if(!row.items("CONTEXT").contains(text))row.add("CONTEXT",text);
                forward.add(Json.object("from",edge.from,"to",edge.to,"kind",edge.kind,"confidence",edge.confidence.name(),"evidenceId",edge.evidenceId,"evidence",proof,"targetLabel",target.label));
            }
        }
        for(Target target:targets.values()){
            Set<String> apiIds=new TreeSet<>(),entryIds=new TreeSet<>();
            for(RelationIndex.Edge edge:index.incoming(target.id)){
                SemanticEntry row=entries.get(edge.from);
                if (row == null) throw new IllegalStateException("Missing relation origin");
                entryIds.add(edge.from);if(!row.get("API_ID").isEmpty())apiIds.add(row.get("API_ID"));
            }
            reverse.add(Json.object("targetId",target.id,"kind",target.kind,"label",target.label,"apiIds",apiIds,"entryIds",entryIds,"apiCount",apiIds.size(),"entryCount",entryIds.size(),"status","STATIC_RELATIONS_ONLY"));
        }
        return new Result(forward,reverse);
    }

    /** 빈 근거·대상은 관계로 생성하지 않는다. 같은 근거는 안정 ID로 재사용한다. */
    private static void add(List<RelationIndex.Edge> edges,Map<String,Target> targets,Map<String,String> evidence,String entry,String kind,String id,String label,String proof,Confidence confidence){
        if(entry.isEmpty()||id.isEmpty()||proof==null||proof.isEmpty())return;
        String evidenceId=StableId.of("EVIDENCE",proof);
        targets.putIfAbsent(id,new Target(id,kind,label));evidence.putIfAbsent(evidenceId,proof);
        edges.add(new RelationIndex.Edge(entry,id,kind,evidenceId,confidence));
    }

    public static Result build(List<JavaSourceAnalyzer.Row> rows){LegacyRowBridge bridge=new LegacyRowBridge();Result result=buildSemantic(bridge.importRows(rows));bridge.sync();return result;}
}
