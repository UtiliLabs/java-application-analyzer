package io.javaapplicationanalyzer.analysis;

import org.w3c.dom.*;
import java.util.*;

/** MyBatis 동적 태그의 실행 없는 구조 분석. 조건식/반복값을 평가하거나 실제 SQL이라고 단정하지 않는다. */
final class DynamicSqlShape {
    /** 각 형태에는 선택한 구조의 순번만 남긴다. 실제 OGNL 및 값은 출력하지 않는다. */
    static final class Shape {final String sql,condition;Shape(String sql,String condition){this.sql=sql;this.condition=condition;}}
    private final Map<String,Element> fragments;
    private final String namespace;
    private final int cap;
    private int steps,ordinal;
    private final List<String> notes=new ArrayList<>();
    private final Set<Element> active=Collections.newSetFromMap(new IdentityHashMap<Element,Boolean>());
    /** 분기 폭발과 반복되는 include에 대한 실행별 상한을 둔다. */
    DynamicSqlShape(Map<String,Element> fragments,String namespace,int cap){this.fragments=fragments;this.namespace=namespace;this.cap=Math.min(cap,32);}
    /** 지원 태그 전체를 구조적으로 읽되 조건 만족 여부는 추론하지 않는다. */
    List<Shape> shapes(Element root){return contents(root,0);}
    List<String> notes(){return Collections.unmodifiableList(notes);}
    private List<Shape> contents(Element parent,int depth){
        if(depth>16)throw new SqlAnalysisLimit("SQL_DYNAMIC_DEPTH_LIMIT",16);
        if(++steps>512)throw new SqlAnalysisLimit("SQL_DYNAMIC_STEP_LIMIT",512);
        if(!active.add(parent))throw invalid();
        try{List<Shape> result=one("","");for(Node node=parent.getFirstChild();node!=null;node=node.getNextSibling()){
            List<Shape> next;if(node instanceof Text||node instanceof CDATASection)next=one(node.getNodeValue(),"");else if(node instanceof Element)next=element((Element)node,depth+1);else continue;
            result=combine(result,next);
        }return result;}finally{active.remove(parent);}
    }
    private List<Shape> element(Element e,int depth){
        if(e.getNamespaceURI()!=null&&!e.getNamespaceURI().isEmpty())throw invalid();String tag=e.getTagName();int no=++ordinal;if(depth>16)throw new SqlAnalysisLimit("SQL_DYNAMIC_DEPTH_LIMIT",16);
        if(steps>512)throw new SqlAnalysisLimit("SQL_DYNAMIC_STEP_LIMIT",512);
        switch(tag){
            case "include": {String ref=e.getAttribute("refid");if(ref.startsWith(namespace+"."))ref=ref.substring(namespace.length()+1);if(!ref.matches("[A-Za-z_][A-Za-z0-9_]*")||e.hasChildNodes()||!fragments.containsKey(ref))throw invalid();return contents(fragments.get(ref),depth);}
            case "if": {notes.add("if #"+no+" 조건식 존재 / 실제 평가 미확인");List<Shape> out=new ArrayList<>(one("","if #"+no+" 미포함 후보"));for(Shape s:contents(e,depth))append(out,new Shape(s.sql,join("if #"+no+" 포함 후보",s.condition)));return out;}
            case "choose": {List<Shape> out=new ArrayList<>();boolean otherwise=false;int branch=0;for(Node node=e.getFirstChild();node!=null;node=node.getNextSibling())if(node instanceof Element){Element choice=(Element)node;if(choice.getNamespaceURI()!=null&&!choice.getNamespaceURI().isEmpty())throw invalid();String kind=choice.getTagName();if(!kind.equals("when")&&!kind.equals("otherwise")||otherwise)throw invalid();otherwise=kind.equals("otherwise");int number=++branch;for(Shape s:contents(choice,depth))append(out,new Shape(s.sql,join("choose #"+no+" "+kind+" #"+number+" 후보",s.condition)));}else if(node instanceof Text&&!node.getNodeValue().trim().isEmpty())throw invalid();if(branch==0)throw invalid();if(!otherwise)append(out,new Shape("","choose #"+no+" 선택 없음 후보"));notes.add("choose #"+no+" 분기 "+branch+"개 / 실제 첫 만족 조건 미확인");return out;}
            case "where": return trim(contents(e,depth),"WHERE","","AND|OR","");
            case "set": return trim(contents(e,depth),"SET","","",",");
            case "trim": {String prefix=e.getAttribute("prefix").trim(),suffix=e.getAttribute("suffix").trim(),first=e.getAttribute("prefixOverrides").trim(),last=e.getAttribute("suffixOverrides").trim();if(!Arrays.asList("","WHERE","SET","(").contains(prefix)||!Arrays.asList("", ")").contains(suffix)||!Arrays.asList("","AND","OR","AND|OR","OR|AND",",").contains(first.replaceAll("\\s+",""))||!Arrays.asList("",",").contains(last))throw invalid();return trim(contents(e,depth),prefix,suffix,first.replaceAll("\\s+",""),last);}
            case "foreach": {
                notes.add("foreach #"+no+" 반복 선언 / 실제 collection·반복 횟수 미확인");
                // 한 개 이상인 단순 IN 목록의 구조만 생성한다. item은 실제 @Param 이름이 아니므로
                // 위치 자리표시자를 사용하고, 빈 목록은 별도 형태로 남겨 잘못된 바인딩을 만들지 않는다.
                String item=e.getAttribute("item"),collection=e.getAttribute("collection");
                if(!item.matches("[A-Za-z_][A-Za-z0-9_]*")||!collection.matches("[A-Za-z_][A-Za-z0-9_.]*")||!e.getAttribute("open").equals("(")||!e.getAttribute("close").equals(")")||!e.getAttribute("separator").equals(","))throw invalid();
                for(Node node=e.getFirstChild();node!=null;node=node.getNextSibling())if(!(node instanceof Text)&&!(node instanceof CDATASection))throw invalid();
                if(!e.getTextContent().trim().equals("#{"+item+"}"))throw invalid();
                List<Shape> out=new ArrayList<>(one("","foreach #"+no+" 빈 목록 후보"));append(out,new Shape("(?)","foreach #"+no+" 한 개 이상 구조 후보; 실제 반복 바인딩 미확인"));return out;
            }
            default: notes.add("미지원 동적 태그 / 원문 미출력");throw invalid();
        }
    }
    /** MyBatis where/set/trim의 제한된 고정 접두·접미 토큰만 처리한다. 사용자 정규식을 실행하지 않는다. */
    private List<Shape> trim(List<Shape> input,String prefix,String suffix,String first,String last){List<Shape> result=new ArrayList<>();for(Shape s:input){String body=s.sql.trim();for(String token:first.split("\\|")){if(token.isEmpty())continue;if(token.equals(",")&&body.startsWith(",")){body=body.substring(1).trim();break;}if(body.length()>token.length()&&body.regionMatches(true,0,token,0,token.length())&&Character.isWhitespace(body.charAt(token.length()))){body=body.substring(token.length()).trim();break;}}if(last.equals(",")&&body.endsWith(","))body=body.substring(0,body.length()-1).trim();append(result,new Shape(body.isEmpty()?"":prefix+" "+body+" "+suffix,s.condition));}return result;}
    private List<Shape> combine(List<Shape> left,List<Shape> right){List<Shape> out=new ArrayList<>();for(Shape a:left)for(Shape b:right){if((long)a.sql.length()+b.sql.length()+1>8192)throw new SqlAnalysisLimit("SQL_DYNAMIC_LENGTH_LIMIT",8192);append(out,new Shape(a.sql+" "+b.sql,join(a.condition,b.condition)));}return out;}
    private void append(List<Shape> out,Shape shape){if(out.size()>=cap)throw new SqlAnalysisLimit("SQL_DYNAMIC_PATH_LIMIT",cap);out.add(shape);}
    private static List<Shape> one(String text,String condition){return Collections.singletonList(new Shape(text,condition));}
    private static String join(String a,String b){return a.isEmpty()?b:b.isEmpty()?a:a+"; "+b;}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("지원 동적 SQL 구조 또는 탐색 한도 불일치");}
}
