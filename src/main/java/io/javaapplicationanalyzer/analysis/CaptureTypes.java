package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Analysis-run existential types. Capture identities are scoped to one type
 * resolution, and are never equated merely because their bounds agree. */
final class CaptureTypes {
    private static final int LIMIT=8192;
    static final class Bounds {
        final Unit scope;
        final String upper,lower;
        Bounds(Unit scope,String upper,String lower){this.scope=scope;this.upper=upper;this.lower=lower;}
    }
    private final Map<String,Bounds> bounds=new HashMap<>();
    private int sequence;
    static boolean token(String text){return text!=null&&text.matches("#[0-9]+#");}
    Bounds get(String token){return bounds.get(token);}
    /** 선언의 타입 변수는 실행 시 선택된 타입 인자와 다른 항등성을 가진다. */
    Map<String,String> declarations(InvocationResolver resolver,Type owner,List<? extends TypeParameterTree> parameters,Map<String,String> enclosing){
        if(parameters.isEmpty())return Collections.emptyMap();
        Map<String,String> local=new LinkedHashMap<>();
        for(TypeParameterTree parameter:parameters){
            String id=next(owner.u);
            local.put(parameter.getName(),id==null?"<unresolved-type-variable>":id);
        }
        Map<String,String> environment=new LinkedHashMap<>(enclosing);environment.putAll(local);
        for(TypeParameterTree parameter:parameters){
            String id=local.get(parameter.getName());
            if(!token(id))continue;
            Set<String> upper=new LinkedHashSet<>();
            for(Tree bound:parameter.getBounds()){
                String resolved=resolver.resolveType(owner,bound.toString(),environment);
                upper.add(resolved==null?"<unresolved-type-bound>":resolved);
            }
            bounds.put(id,new Bounds(owner.u,upper.isEmpty()?"java.lang.Object":String.join(" & ",upper),null));
        }
        return Collections.unmodifiableMap(local);
    }
    private String next(Unit scope){
        if(bounds.size()>=LIMIT||sequence==Integer.MAX_VALUE)return null;
        String id="#"+(++sequence)+"#";
        bounds.put(id,new Bounds(scope,"java.lang.Object",null));
        return id;
    }
    String convert(InvocationResolver resolver,Type caller,String type){
        List<String> args=DeclaredTypeResolver.typeArguments(type);
        if(args==null||args.stream().noneMatch(a->a.startsWith("?")))return type;
        if(!resolver.runtimeTypes().known(caller.u,type))return null;
        String raw=TypeEnvironment.raw(type);
        Type owner=resolver.uniqueType(caller,raw);
        List<TypeParameterTree> parameters=owner==null?Collections.emptyList():owner.c.getTypeParameters();
        if(owner==null?!PlatformTypeHierarchy.validUse(raw,type):parameters.size()!=args.size())return null;
        List<String> replaced=new ArrayList<>(args),created=new ArrayList<>();
        Map<String,String> environment=new LinkedHashMap<>();
        try {
            for(int i=0;i<args.size();i++)if(args.get(i).startsWith("?")){
                String id=next(caller.u);if(id==null)return null;
                created.add(id);replaced.set(i,id);
            }
            for(int i=0;i<parameters.size();i++)environment.put(parameters.get(i).getName(),replaced.get(i));
            for(int i=0;i<args.size();i++){
                String argument=args.get(i);if(!argument.startsWith("?"))continue;
                Set<String> upper=new LinkedHashSet<>();String lower=null;
                if(owner!=null)for(Tree bound:parameters.get(i).getBounds()){
                    String resolved=resolver.resolveType(owner,bound.toString(),environment);
                    if(resolved==null)return null;upper.add(resolved);
                }
                if(argument.startsWith("? extends ")){
                    String resolved=resolver.resolveType(caller,argument.substring(10),Collections.emptyMap());
                    if(resolved==null)return null;upper.add(resolved);
                }else if(argument.startsWith("? super ")){
                    lower=resolver.resolveType(caller,argument.substring(8),Collections.emptyMap());if(lower==null)return null;
                }else if(!argument.equals("?"))return null;
                if(upper.isEmpty())upper.add("java.lang.Object");
                if(upper.size()>1)upper.remove("java.lang.Object");
                bounds.put(replaced.get(i),new Bounds(caller.u,String.join(" & ",upper),lower));
            }
            RuntimeTypeRelations relations=resolver.runtimeTypes();
            for(String id:created){Bounds b=bounds.get(id);if(!relations.known(b.scope,b.upper)||b.lower!=null&&(!relations.known(b.scope,b.lower)||relations.assignable(b.scope,b.upper,b.scope,b.lower)!=RuntimeTypeRelations.Relation.YES))return null;}
            String result=raw+"<"+String.join(",",replaced)+">";created.clear();return result;
        }finally{for(String id:created)bounds.remove(id);}
    }
}
