package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.*;
import java.util.*;
import org.w3c.dom.*;

/** 한 모듈의 명시 MyBatis 매퍼 리소스와 환경 선언만 연결한다. 리소스 외부 해석과 DB 연결을 하지 않는다. */
final class MapperDataSources {
    private static final class Candidates {
        final Map<String,SqlFact.DataSource> sources=new TreeMap<>();
        boolean limited;
    }

    private final int limit;
    private final Map<List<String>,Candidates> candidates=new HashMap<>();

    MapperDataSources(int limit){this.limit=limit;}

    void add(SourceFile file,String module,Element configuration){
        Element environments=one(configuration,"environments"),mappers=one(configuration,"mappers");
        if(environments==null||mappers==null)return;
        String defaultId=environments.getAttribute("default");
        Map<String,Integer> counts=new HashMap<>();
        List<Element> declarations=children(environments,"environment");
        for(Element entry:declarations)counts.merge(entry.getAttribute("id"),1,Integer::sum);
        List<SqlFact.DataSource> sources=new ArrayList<>();
        boolean limited=false;
        for(Element entry:declarations){
            String name=entry.getAttribute("id");
            Element dataSource=one(entry,"dataSource"),transactions=one(entry,"transactionManager");
            if(!name.matches("[A-Za-z_][A-Za-z0-9_.-]{0,79}")||!WireNamePolicy.safe(name)||counts.get(name)!=1
                    ||!typeDeclared(dataSource)||!typeDeclared(transactions))continue;
            if(sources.size()==limit){limited=true;break;}
            sources.add(new SqlFact.DataSource(StableId.of("DATA_SOURCE",file.relativePath,name),name,file.relativePath,name.equals(defaultId)));
        }
        if(sources.isEmpty())return;
        // 선택 가능한 경로는 발견된 동일 모듈의 표준 리소스 루트로 한정한다.
        for(Element mapper:children(mappers,"mapper")){
            String resource=mapper.getAttribute("resource");
            if(mapper.hasAttribute("url")||mapper.hasAttribute("class")||resource.length()>512
                    ||!resource.matches("(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\\.xml"))continue;
            Candidates indexed=candidates.computeIfAbsent(Arrays.asList(module,file.scope.name(),resource),key->new Candidates());
            for(SqlFact.DataSource source:sources){
                if(indexed.sources.containsKey(source.id))continue;
                if(indexed.sources.size()==limit){indexed.limited=true;break;}
                indexed.sources.put(source.id,source);
            }
            indexed.limited|=limited;
        }
    }

    void bind(List<SemanticEntry> rows){
        for(SemanticEntry row:rows){
            if(row.sqlFacts.isEmpty())continue;
            String module=row.sourceModule;
            String root=(module.isEmpty()?"":module+"/")+"src/"+row.sourceScope.name().toLowerCase(Locale.ROOT)+"/resources/";
            String file=row.sqlDeclaration.file;
            if(!file.startsWith(root))continue;
            Candidates refs=candidates.get(Arrays.asList(module,row.sourceScope.name(),file.substring(root.length())));
            if(refs==null)continue;
            row.sqlFacts.replaceAll(fact->fact.withDataSources(refs.sources.values()));
            SqlFactProjection.scopedTables(row);
            row.add("DIAGNOSTICS","MyBatis 환경별 DataSource 후보 / 실제 팩토리·활성 환경 미확인");
            if(refs.limited)row.add("DIAGNOSTICS","MyBatis DataSource 후보 상한 도달 / 추가 연결 미확인");
        }
    }

    private static boolean typeDeclared(Element declaration){
        return declaration!=null&&declaration.getAttribute("type").matches("[A-Za-z_][A-Za-z0-9_.$]{0,255}");
    }

    private static Element one(Element parent,String tag){
        List<Element> elements=children(parent,tag);
        return elements.size()==1?elements.get(0):null;
    }

    private static List<Element> children(Element parent,String tag){
        List<Element> result=new ArrayList<>();
        for(Node node=parent.getFirstChild();node!=null;node=node.getNextSibling())
            if(node instanceof Element&&node.getNamespaceURI()==null&&node.getNodeName().equals(tag))result.add((Element)node);
        return result;
    }
}
