package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Run-scoped source declaration and concrete generic type resolution.
 * Shared by flow, method matching and DTO analysis; no framework or report dependency. */
final class DeclaredTypeResolver {
    private final JavaDeclarationIndex index;
    final CaptureTypes captures=new CaptureTypes();
    DeclaredTypeResolver(JavaDeclarationIndex index){this.index=Objects.requireNonNull(index);}
    /** 가장 가까운 실제 선언의 정적 멤버 타입을 바깥 타입보다 먼저 선택한다. */
    Map<String,String> lexicalTypes(Type owner,MethodTree method,Map<String,String> bindings){
        Map<String,String> result=new LinkedHashMap<>(bindings);
        Type current=owner;
        while(current!=null){
            for(Tree child:current.c.getMembers())if(child instanceof ClassTree){
                String name=((ClassTree)child).getSimpleName(),fq=current.fq+"."+name;
                if(index.lookup(current.u,fq).size()==1)result.putIfAbsent(name,fq);
            }
            int dot=current.localName.lastIndexOf('.');
            if(dot<0)break;
            List<Type> enclosing=index.lookup(current.u,current.fq.substring(0,current.fq.lastIndexOf('.')));
            current=enclosing.size()==1?enclosing.get(0):null;
        }
        if(method!=null)for(TypeParameterTree parameter:method.getTypeParameters())
            result.remove(parameter.getName());
        return Collections.unmodifiableMap(result);
    }
    boolean platformOptional(Unit unit,String concrete){
        return concrete!=null&&"java.util.Optional".equals(TypeEnvironment.raw(concrete))&&index.lookup(unit,"java.util.Optional").isEmpty();
    }
    String optionalElement(Unit unit,String concrete){
        if(!platformOptional(unit,concrete))return null;
        List<String> parameters=typeArguments(concrete);
        if(parameters==null||parameters.size()!=1||parameters.get(0).startsWith("?"))return null;
        return parameters.get(0);
    }
    /** 구체 타입 인자를 소스 선언의 import 문맥에서 해석한다. 와일드카드와 불명확한 인자는 추측하지 않는다. */
    String resolve(Unit u,String expression,Map<String,String> arguments,int depth){
        if(depth>16||expression==null)return null;
        String text=expression.trim();
        if(CaptureTypes.token(text))return captures.get(text)==null?null:text;
        List<String> intersection=TypeEnvironment.intersection(text);
        if(!intersection.isEmpty()){
            List<String> resolved=new ArrayList<>();for(String part:intersection){String bound=resolve(u,part,arguments,depth+1);if(bound==null||bound.startsWith("?")||RuntimeTypeRelations.primitive(bound))return null;resolved.add(bound);}
            return String.join(" & ",resolved);
        }
        // Wildcards are type arguments, not concrete allocation types. Preserve
        // their bound for the common assignment/invocation relation.
        if(text.equals("?"))return "?";
        if(text.startsWith("? extends ")||text.startsWith("? super ")){
            int split=text.startsWith("? extends ")?10:8;
            String bound=resolve(u,text.substring(split),arguments,depth+1);
            return bound==null||bound.startsWith("?")?null:text.substring(0,split)+bound;
        }
        if(text.endsWith("[]")){String element=resolve(u,text.substring(0,text.length()-2),arguments,depth+1);return element==null||!TypeEnvironment.intersection(element).isEmpty()?null:element+"[]";}
        int generic=text.indexOf('<');
        if(generic>=0){
            List<String> values=typeArguments(text);if(values==null)return null;
            String raw=resolve(u,text.substring(0,generic),arguments,depth+1);if(raw==null)return null;
            List<String> resolved=new ArrayList<>();for(String value:values){String v=resolve(u,value,arguments,depth+1);if(v==null)return null;resolved.add(v);}
            return raw+"<"+String.join(",",resolved)+">";
        }
        if(!text.matches("[A-Za-z_$][\\w$]*(?:\\.[A-Za-z_$][\\w$]*)*"))return null;
        if(arguments.containsKey(text))return arguments.get(text);
        int dot=text.indexOf('.');
        if(dot>0&&arguments.containsKey(text.substring(0,dot))){
            String candidate=arguments.get(text.substring(0,dot))+text.substring(dot);
            return index.lookup(u,candidate).size()==1?candidate:null;
        }
        if(text.matches("boolean|byte|short|int|long|float|double|char|void"))return text;
        String resolved=u.resolve(text);
        if(!resolved.equals(text)||text.contains(".")||!index.lookup(u,resolved).isEmpty())return resolved;
        if(PlatformTypeHierarchy.contains("java.lang."+text)||text.equals("Void"))return "java.lang."+text;
        return null;
    }
    /** 중첩 제네릭 내부 쉼표를 보존하고 최상위 타입 인자만 분리한다. */
    static List<String> typeArguments(String text){
        if(text==null||!TypeEnvironment.intersection(text).isEmpty())return null;
        int start=text.indexOf('<');if(start<=0||!text.endsWith(">"))return null;
        List<String> values=new ArrayList<>();int level=0,from=start+1;
        for(int i=from;i<text.length()-1;i++){char ch=text.charAt(i);if(ch=='<')level++;else if(ch=='>'){if(--level<0)return null;}else if(ch==','&&level==0){String v=text.substring(from,i).trim();if(v.isEmpty())return null;values.add(v);from=i+1;}}
        String last=text.substring(from,text.length()-1).trim();if(level!=0||last.isEmpty()||values.size()>31)return null;values.add(last);return values;
    }
}
