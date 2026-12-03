package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.model.*;
import java.util.*;

/** Spring declaration adapter. It consumes the shared declaration index and
 * produces typed mapping facts, not API rows or data-flow state. Also used by
 * Feign's Spring mapping contract. No dependency on the core path executor. */
final class SpringRouteAnalyzer {
    private static final String SPRING="org.springframework.web.bind.annotation.";
    private static final List<String> VERBS=Arrays.asList("Get","Post","Put","Patch","Delete");
    private final JavaDeclarationIndex declarations;
    SpringRouteAnalyzer(JavaDeclarationIndex declarations){this.declarations=Objects.requireNonNull(declarations);}
    static final class Mapping {
        final Type owner;final AnnotationTree annotation;final List<String> methods;
        Mapping(Type owner,AnnotationTree annotation,List<String> methods){this.owner=owner;this.annotation=annotation;this.methods=Collections.unmodifiableList(new ArrayList<>(methods));}
    }
    List<Mapping> mappings(Type owner,ModifiersTree mods,List<Diagnostic> diagnostics,boolean allowMeta){
        List<Mapping> found=new ArrayList<>();Unit u=owner.u;
        for(AnnotationTree a:mods.getAnnotations()){
            String name=u.name(a.getAnnotationType());List<String> verbs=null;
            for(String verb:VERBS)if(name.equals(SPRING+verb+"Mapping"))verbs=Collections.singletonList(verb.toUpperCase(Locale.ROOT));
            if(name.equals(SPRING+"RequestMapping")){
                verbs=httpMethods(owner,a);
                if(verbs.contains("UNRESOLVED"))note(diagnostics,"ROUTE_METHOD_UNRESOLVED",u.loc(a),"HTTP 메서드 표현식 미해결");
                if(verbs.isEmpty())verbs=Collections.singletonList("ANY");
            }
            if(verbs!=null){found.add(new Mapping(owner,a,verbs));continue;}
            if(!allowMeta)continue;
            List<Type> candidates=declarations.lookup(owner.u,name);
            if(candidates.size()!=1||candidates.get(0).c.getKind()!=Tree.Kind.ANNOTATION_TYPE)continue;
            Type meta=candidates.get(0);List<Mapping> fixed=mappings(meta,meta.c.getModifiers(),diagnostics,false);if(fixed.isEmpty())continue;
            // Attribute overrides and nested composition need more semantic proof.
            boolean attributes=meta.c.getMembers().stream().anyMatch(member->member instanceof MethodTree);
            if(attributes||!a.getArguments().isEmpty()||fixed.size()!=1){note(diagnostics,"ROUTE_META_UNRESOLVED",u.loc(a),"합성 매핑 속성 또는 복수 매핑 미해결");continue;}
            found.add(fixed.get(0));
        }
        return found;
    }
    boolean declaresMapping(Type owner,ModifiersTree mods,boolean allowMeta){
        for(AnnotationTree a:mods.getAnnotations()){
            String name=owner.u.name(a.getAnnotationType());if(name.equals(SPRING+"RequestMapping"))return true;
            for(String verb:VERBS)if(name.equals(SPRING+verb+"Mapping"))return true;
            if(allowMeta){List<Type> candidates=declarations.lookup(owner.u,name);if(candidates.size()==1&&candidates.get(0).c.getKind()==Tree.Kind.ANNOTATION_TYPE&&declaresMapping(candidates.get(0),candidates.get(0).c.getModifiers(),false))return true;}
        }
        return false;
    }
    private List<String> httpMethods(Type owner,AnnotationTree annotation){
        String spring=SPRING+"RequestMethod";
        Set<String> out=new LinkedHashSet<>();
        Map<String,String> lexical=new DeclaredTypeResolver(declarations).lexicalTypes(owner,null,Collections.emptyMap());
        for(ExpressionTree expression:AnnotationValues.elements(AnnotationValues.argument(annotation,"method"))){
            String value="",declaration=null;
            if(expression instanceof MemberSelectTree){
                MemberSelectTree member=(MemberSelectTree)expression;
                value=member.getIdentifier();
                declaration=StandardReceiver.staticType(member.getExpression(),name->declarations.shadowsValue(owner,name),
                        name->lexical.getOrDefault(name,owner.u.resolve(name)));
            }else if(expression instanceof IdentifierTree){
                value=((IdentifierTree)expression).getName();
                if(!declarations.shadowsValue(owner,value))declaration=declarations.importedValueOwner(owner.u,value,spring);
            }
            out.add(spring.equals(declaration)&&declarations.lookup(owner.u,spring).isEmpty()
                    &&value.matches("GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE")?value:"UNRESOLVED");
        }
        return new ArrayList<>(out);
    }
    private static void note(List<Diagnostic> diagnostics,String code,String path,String reason){diagnostics.add(new Diagnostic(code,path,Confidence.PARTIAL,reason,"소스 선언 및 미지원 패턴을 수동 확인하세요."));}
}
