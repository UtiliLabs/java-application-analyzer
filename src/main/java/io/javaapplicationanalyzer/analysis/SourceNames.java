package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** 소스에 명시된 업무·데이터 설명과 사전 기반 후보를 같은 규칙으로 해석한다. */
final class SourceNames {
    private static final Set<String> ATTRIBUTES=new LinkedHashSet<>(Arrays.asList(
            "koreanName","koName","businessName","displayName","label","title","summary","description","name","value"));
    private static final Map<String,String> TERMS=new HashMap<>();
    static {
        String[][] entries={
                {"get find select","조회"},{"create insert save","등록"},{"update","수정"},{"delete","삭제"},
                {"member","회원"},{"customer cust","고객"},{"account acct","계좌"},{"detail","상세"},
                {"phone phoneno mobile","전화번호"},{"email","이메일"},{"memberid","회원 식별자"},
                {"accountno","계좌번호"},{"creditscore","신용점수"},{"customername","고객명"}
        };
        for(String[] entry:entries)for(String key:entry[0].split(" "))TERMS.put(key,entry[1]);
    }
    private SourceNames(){}

    static String description(JavaDeclarationIndex declarations,Unit unit,ModifiersTree modifiers,Tree site,String... attributes){
        return description(declarations,unit,modifiers,site,JavaAnalysisSession::safeDescription,attributes);
    }

    static String description(JavaDeclarationIndex declarations,Unit unit,ModifiersTree modifiers,Tree site,
                              java.util.function.UnaryOperator<String> protection,String... attributes){
        return evidence(declarations,unit,modifiers,site,protection,null,"",attributes);
    }

    /** 선택 우선순위와 안전한 출처 목록을 분리한다. 비공개 값은 수집 시점부터 제외한다. */
    static String evidence(JavaDeclarationIndex declarations,Unit unit,ModifiersTree modifiers,Tree site,
                           java.util.function.UnaryOperator<String> protection,SemanticEntry row,String subject,String... attributes){
        Map<String,String> evidence=new LinkedHashMap<>();
        String selected="";
        for(String attribute:attributes){
            int separator=attribute.indexOf('#');
            AnnotationTree annotation=unit.ann(modifiers,attribute.substring(0,separator));
            String key=attribute.substring(separator+1);
            String value=literal(annotation,key,protection);
            if(!value.isEmpty()){
                if(selected.isEmpty())selected=value;
                evidence.put(attribute+" / "+unit.loc(annotation),value);
            }else if(row!=null&&AnnotationValues.argument(annotation,key)!=null)
                row.add("DIAGNOSTICS",subject+" / "+attribute+" / 설명 보호 또는 미확정");
        }
        Set<String> candidates=new LinkedHashSet<>();
        for(AnnotationTree annotation:modifiers.getAnnotations()){
            String name=unit.name(annotation.getAnnotationType());
            List<Type> source=declarations.lookup(unit,name);
            if(source.size()!=1||source.get(0).c.getKind()!=Tree.Kind.ANNOTATION_TYPE)continue;
            String simple=name.substring(name.lastIndexOf('.')+1).toLowerCase(Locale.ROOT);
            boolean naming=simple.matches(".*(name|label|title|description|business|biz|명칭|업무|설명).*");
            for(String attribute:ATTRIBUTES){
                if(!naming&&(attribute.equals("name")||attribute.equals("value")))continue;
                if(source.get(0).namedMethods(attribute).stream().noneMatch(m->m.getReturnType()!=null
                        &&m.getReturnType().toString().matches("String|java\\.lang\\.String")&&m.getParameters().isEmpty()))continue;
                String value=literal(annotation,attribute,protection);
                if(korean(value)){
                    candidates.add(value);
                    evidence.put(name+"#"+attribute+" / "+unit.loc(annotation),value);
                }
            }
        }
        String doc=comment(site,protection);
        if(!doc.isEmpty())evidence.put("Javadoc / "+unit.loc(site),doc);
        if(selected.isEmpty())selected=candidates.size()==1?candidates.iterator().next():doc;
        publish(row,subject,evidence,selected);
        return selected;
    }

    static void publish(SemanticEntry row,String subject,Map<String,String> evidence,String selected){
        if(row==null||evidence.isEmpty())return;
        boolean conflict=new HashSet<>(evidence.values()).size()>1;
        for(Map.Entry<String,String> item:evidence.entrySet()){
            String detail=subject+" / "+item.getKey()+" / "+item.getValue();
            if(!row.items("ENTRY_SOURCE").contains(detail))row.add("ENTRY_SOURCE",detail);
            if(conflict)row.add("SPEC_DIFF","명시 설명 상충 / "+detail
                    +(selected.equals(item.getValue())?" / 선택":" / 후보"));
        }
    }

    /** 명시 API 이름이 따로 있어도 업무 설명으로 사용할 문서 주석은 보존한다. */
    static String comment(Tree site,java.util.function.UnaryOperator<String> protection){
        String comment=site.doc();
        if(comment==null)return "";
        List<String> lines=new ArrayList<>();
        for(String line:comment.split("\\R")){
            String prose=line.trim().replaceFirst("^\\*+\\s*","");
            if(prose.startsWith("@"))break;
            if(!prose.isEmpty())lines.add(prose);
        }
        return protection.apply(String.join(" ",lines));
    }

    private static String literal(AnnotationTree annotation,String attribute,java.util.function.UnaryOperator<String> protection){
        ExpressionTree value=AnnotationValues.argument(annotation,attribute);
        Object text=value instanceof LiteralTree?((LiteralTree)value).getValue():null;
        return text instanceof String?protection.apply((String)text):"";
    }

    static boolean korean(String value){return value.matches("(?s).*[가-힣].*");}

    /** 전체 키 우선. 복합 이름은 모든 토큰에 근거가 있을 때만 합성한다. */
    static String infer(String name,Map<String,String> dictionary){
        String normalized=normalize(name);
        if(normalized.isEmpty())return "";
        String full=term(normalized,dictionary);
        if(!full.isEmpty())return full;
        List<String> words=new ArrayList<>();
        String boundary=name.replaceAll("([A-Z]+)([A-Z][a-z])","$1_$2").replaceAll("([a-z0-9])([A-Z])","$1_$2");
        for(String token:boundary.split("[^A-Za-z0-9]+")){
            if(token.isEmpty())continue;
            String translated=term(normalize(token),dictionary);
            if(translated.isEmpty())return "";
            words.add(translated);
        }
        return String.join(" ",words);
    }

    private static String normalize(String name){return name.replaceAll("[^A-Za-z0-9]","").toLowerCase(Locale.ROOT);}

    private static String term(String key,Map<String,String> dictionary){
        String result=null;
        for(Map.Entry<String,String> entry:dictionary.entrySet())if(normalize(entry.getKey()).equals(key)){
            if(result!=null&&!result.equals(entry.getValue()))return "";
            result=entry.getValue();
        }
        return result==null?TERMS.getOrDefault(key,""):result;
    }
}
