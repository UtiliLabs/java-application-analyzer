package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import static io.javaapplicationanalyzer.analysis.DeclaredTypeResolver.typeArguments;
import java.util.*;

/** Source DTO serialization declaration analysis. Consumes the shared type index,
 * produces an immutable directional field shape and diagnostics without a Row or SemanticEntry. */
final class DtoShapeAnalyzer {
    enum Direction { REQUEST, RESPONSE }
    static final class Shape {
        final boolean complete;
        final List<DtoField> fields;
        final List<String> diagnostics;
        final Set<String> duplicateWires;
        Shape(boolean complete,List<DtoField> fields,List<String> diagnostics){
            this.complete=complete;this.fields=Collections.unmodifiableList(new ArrayList<>(fields));
            this.diagnostics=Collections.unmodifiableList(new ArrayList<>(diagnostics));
            Set<String> seen=new HashSet<>(),duplicates=new LinkedHashSet<>();
            for(DtoField field:fields)if(!seen.add(field.wire))duplicates.add(field.wire);
            duplicateWires=Collections.unmodifiableSet(duplicates);
        }
    }
    private final JavaDeclarationIndex index;
    private final DeclaredTypeResolver types;
    DtoShapeAnalyzer(JavaDeclarationIndex index,DeclaredTypeResolver types){this.index=Objects.requireNonNull(index);this.types=Objects.requireNonNull(types);}
    Shape analyze(DtoUse use,Direction direction){
        Objects.requireNonNull(direction);List<DtoField> fields=new ArrayList<>();List<String> diagnostics=new ArrayList<>();
        boolean complete=collect(Objects.requireNonNull(use),use,direction,diagnostics,fields,new HashSet<>(),0);
        return new Shape(complete,fields,diagnostics);
    }
    private static String literal(ExpressionTree e){return e instanceof LiteralTree&&((LiteralTree)e).getValue() instanceof String?(String)((LiteralTree)e).getValue():null;}
    /** 원래 선언 타입과 구체 타입 인자 매핑을 함께 보존한다. */
    static final class DtoUse {
        final Type owner;final Map<String,String> arguments;
        DtoUse(Type owner,Map<String,String> arguments){this.owner=owner;this.arguments=Collections.unmodifiableMap(new LinkedHashMap<>(arguments));}
    }
    DtoUse use(Unit unit,String concrete){
        int g=concrete.indexOf('<');String raw=g<0?concrete:concrete.substring(0,g);
        List<Type> declarations=index.lookup(unit,raw);if(declarations==null||declarations.size()!=1)return null;
        Type t=declarations.get(0);List<String> arguments=g<0?Collections.emptyList():typeArguments(concrete);
        if(arguments==null||arguments.size()!=t.c.getTypeParameters().size())return null;
        Map<String,String> binding=new LinkedHashMap<>();for(int i=0;i<arguments.size();i++)binding.put(t.c.getTypeParameters().get(i).getName().toString(),arguments.get(i));return new DtoUse(t,binding);
    }
    /** 필드의 원래 선언 및 상속 문맥을 보존한다. */
    static final class DtoField {
        final DtoUse use;final VariableTree field;final String wire;
        DtoField(DtoUse use,VariableTree field,String wire){this.use=use;this.field=field;this.wire=wire;}
    }
    /** 정적 상속 체인을 수집한다. 외부 부모·순환·복합 직렬화는 진단하고 샘플을 차단한다. */
    private boolean collect(DtoUse use,DtoUse root,Direction direction,List<String> diagnostics,List<DtoField> fields,Set<Type> visited,int depth){
        Type t=use.owner;if(depth>8||!visited.add(t)){diagnostics.add("DTO 상속 순환 또는 깊이 제한 / "+t.u.loc(t.c));return false;}
        boolean complete=true;
        Tree parent=t.c.getExtendsClause();if(parent!=null){String name=types.resolve(t.u,parent.toString(),types.lexicalTypes(t,null,use.arguments),0);if(!"java.lang.Object".equals(name)){DtoUse base=name==null?null:use(t.u,name);if(base==null){complete=false;diagnostics.add("DTO 상위 선언 미해결 / "+t.u.loc(t.c));}else if(!collect(base,root,direction,diagnostics,fields,visited,depth+1))complete=false;}}
        // 사용자 직렬화 조건은 단순 필드 모델로 확정할 수 없다. 선언 후보는 유지하되 실행 샘플은 만들지 않는다.
        Set<String> ignored=classIgnoredProperties(t,direction);
        String fieldVisibility=fieldVisibility(t);
        if(ignored==null||fieldVisibility==null||complexJackson(t.u,t.c.getModifiers(),true)){complete=false;diagnostics.add("DTO 클래스 직렬화 조건 미해결 / "+t.u.loc(t.c));}
        if(ignored==null)ignored=Collections.emptySet();
        if(!ignored.isEmpty()){final Set<String> exclusions=ignored;fields.removeIf(field->exclusions.contains(field.wire));}
        for(Tree member:t.c.getMembers()){
            if(member instanceof MethodTree){
                MethodTree method=(MethodTree)member;
                String name=beanName(method,direction);
                boolean visible=name!=null&&(direction==Direction.REQUEST||method.getModifiers().getFlags().contains(Modifier.PUBLIC)
                        ||t.u.ann(method.getModifiers(),"com.fasterxml.jackson.annotation.JsonProperty")!=null);
                if(complexJackson(t.u,method.getModifiers())){
                    complete=false;diagnostics.add("DTO 독립 접근자 또는 직렬화 재정의 미해결 / "+t.u.loc(method));
                } else if(visible&&!hasBackingField(root,name)&&!overridden(root,t,method,direction)){
                    AccessorProperty property=independentProperty(t,method,name,direction);
                    if(property==null){complete=false;diagnostics.add("DTO 독립 접근자 이름 또는 접근 제한 미해결 / "+t.u.loc(method));}
                    else if(!property.wire.isEmpty()&&!ignored.contains(property.wire)){
                        fields.add(new DtoField(use,property,property.wire));
                        if(t.u.ann(method.getModifiers(),"com.fasterxml.jackson.annotation.JsonProperty")==null){
                            complete=false;
                            diagnostics.add("DTO 독립 접근자 효과 미해결 / "+t.u.loc(method));
                        }
                    }
                }
                continue;
            }
            if(!(member instanceof VariableTree))continue;
            VariableTree v=(VariableTree)member;
            Set<io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier> flags=v.getModifiers().getFlags();if(flags.contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.STATIC))continue;
            AnnotationTree property=t.u.ann(v.getModifiers(),"com.fasterxml.jackson.annotation.JsonProperty"),ignore=t.u.ann(v.getModifiers(),"com.fasterxml.jackson.annotation.JsonIgnore");
            if(complexJackson(t.u,v.getModifiers())){complete=false;diagnostics.add("DTO 필드 직렬화 조건 미해결 / "+t.u.loc(v));}
            String original=v.getName();
            Accessor getter=accessor(root,use,v,Direction.RESPONSE),setter=accessor(root,use,v,Direction.REQUEST);
            if(getter.conflict||setter.conflict){complete=false;diagnostics.add("DTO 속성 접근자 충돌 / "+t.u.loc(v));continue;}
            if(getter.ignored||setter.ignored)continue;
            Accessor selected=direction==Direction.REQUEST?setter:getter;
            Accessor declared=selected.property!=null?selected:direction==Direction.REQUEST?getter:setter;
            Unit propertyUnit=t.u;
            if(property==null&&declared.property!=null){property=declared.property;propertyUnit=declared.owner;}
            boolean visible=visible(fieldVisibility,flags);
            if(property==null&&!v.isRecordComponent()&&!visible&&!selected.present
                    &&!(direction==Direction.REQUEST&&getter.present&&!flags.contains(Modifier.FINAL)))continue;
            if(flags.contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.TRANSIENT)){if(property!=null){complete=false;diagnostics.add("transient 필드 직렬화 재정의 미해결 / "+t.u.loc(v));}continue;}
            if(ignore!=null){ExpressionTree value=AnnotationValues.argument(ignore,"value");if(value==null||value instanceof LiteralTree&&Boolean.TRUE.equals(((LiteralTree)value).getValue())){diagnostics.add("JsonIgnore 제외 선언 / "+t.u.loc(v));continue;}if(!(value instanceof LiteralTree&&Boolean.FALSE.equals(((LiteralTree)value).getValue()))){complete=false;diagnostics.add("JsonIgnore 값 미해결 / "+t.u.loc(v));continue;}}
            ExpressionTree access=AnnotationValues.argument(property,"access");
            if(access!=null){
                Access mode=accessMode(propertyUnit,access);
                if(mode==null){complete=false;diagnostics.add("JsonProperty 접근 방향 미해결 / "+t.u.loc(v));continue;}
                if(direction==Direction.REQUEST&&mode==Access.READ_ONLY||direction==Direction.RESPONSE&&mode==Access.WRITE_ONLY){diagnostics.add("JsonProperty 접근 방향 제외 선언 / "+t.u.loc(v));continue;}
            }
            String n=original,serialized=literal(AnnotationValues.argument(property,"value"));if(AnnotationValues.argument(property,"value")!=null&&serialized==null){complete=false;diagnostics.add("JsonProperty 이름 표현식 미해결 / "+t.u.loc(v));continue;}
            if(serialized!=null&&!serialized.isEmpty())n=serialized;
            if(ignored.contains(n)){diagnostics.add("JsonIgnoreProperties 제외 선언 / "+t.u.loc(v));continue;}
            if(n.length()>200||n.matches(".*[\\p{Cntrl}].*")||!WireNamePolicy.safe(n)){complete=false;diagnostics.add("직렬화 이름 안전 검토 필요 / "+t.u.loc(v));continue;}
            fields.add(new DtoField(use,v,n));
        }
        return complete;
    }
    private boolean overridden(DtoUse root,Type owner,MethodTree method,Direction direction){
        Set<Type> visited=new HashSet<>();
        String property=beanName(method,direction);
        for(DtoUse current=root;current!=null&&current.owner!=owner&&visited.size()<9&&visited.add(current.owner);current=parent(current)){
            if(current.owner.methods.stream().anyMatch(candidate->property.equals(beanName(candidate,direction))))return true;
        }
        return false;
    }
    private static AccessorProperty independentProperty(Type owner,MethodTree method,String name,Direction direction){
        AnnotationTree property=owner.u.ann(method.getModifiers(),"com.fasterxml.jackson.annotation.JsonProperty");
        AnnotationTree ignore=owner.u.ann(method.getModifiers(),"com.fasterxml.jackson.annotation.JsonIgnore");
        ExpressionTree ignored=AnnotationValues.argument(ignore,"value");
        if(ignore!=null){
            if(ignored==null||Boolean.TRUE.equals(literalValue(ignored)))return new AccessorProperty(method,name,"",direction);
            if(!Boolean.FALSE.equals(literalValue(ignored)))return null;
        }
        ExpressionTree access=AnnotationValues.argument(property,"access");
        Access mode=access==null?Access.AUTO:accessMode(owner.u,access);
        if(mode==null)return null;
        if(direction==Direction.REQUEST&&mode==Access.READ_ONLY||direction==Direction.RESPONSE&&mode==Access.WRITE_ONLY)
            return new AccessorProperty(method,name,"",direction);
        ExpressionTree alias=AnnotationValues.argument(property,"value");
        String wire=literal(alias);
        if(alias!=null&&wire==null)return null;
        if(wire==null||wire.isEmpty())wire=name;
        return wire.length()<=200&&!wire.matches(".*[\\p{Cntrl}].*")&&WireNamePolicy.safe(wire)
                ?new AccessorProperty(method,name,wire,direction):null;
    }
    private static Object literalValue(ExpressionTree expression){
        return expression instanceof LiteralTree?((LiteralTree)expression).getValue():null;
    }
    /** 접근자 선언 위치와 방향별 타입을 기존 DTO 필드 소비 경계로 전달한다. */
    private static final class AccessorProperty implements VariableTree {
        final MethodTree method;
        final String name,wire;
        final Tree type;
        AccessorProperty(MethodTree method,String name,String wire,Direction direction){
            this.method=method;this.name=name;this.wire=wire;
            type=direction==Direction.REQUEST?method.getParameters().get(0).getType():method.getReturnType();
        }
        public Kind getKind(){return Kind.VARIABLE;}
        public List<Tree> children(){return Collections.singletonList(type);}
        public long offset(){return method.offset();}
        public long line(){return method.line();}
        public String doc(){return method.doc();}
        public ModifiersTree getModifiers(){return method.getModifiers();}
        public String getName(){return name;}
        public Tree getType(){return type;}
        public ExpressionTree getInitializer(){return null;}
        public boolean isVarArgs(){return false;}
        public boolean isRecordComponent(){return false;}
    }
    private boolean hasBackingField(DtoUse root,String name){
        Set<Type> visited=new HashSet<>();
        for(DtoUse current=root;current!=null&&visited.size()<9&&visited.add(current.owner);current=parent(current)){
            if(current.owner.fields.stream().anyMatch(field->field.getName().equals(name)&&!field.getModifiers().getFlags().contains(Modifier.STATIC)))return true;
        }
        return false;
    }
    private DtoUse parent(DtoUse current){
        Tree declaration=current.owner.c.getExtendsClause();
        if(declaration==null)return null;
        String type=types.resolve(current.owner.u,declaration.toString(),types.lexicalTypes(current.owner,null,current.arguments),0);
        DtoUse parent=type==null?null:use(current.owner.u,type);
        return parent!=null&&parent.owner!=current.owner?parent:null;
    }
    private static final class Accessor{
        boolean present,ignored,conflict;
        AnnotationTree property;
        Unit owner;
    }
    private Accessor accessor(DtoUse root,DtoUse fieldOwner,VariableTree field,Direction direction){
        Accessor access=new Accessor();
        String type=types.resolve(fieldOwner.owner.u,field.getType().toString(),types.lexicalTypes(fieldOwner.owner,null,fieldOwner.arguments),0);
        Set<Type> checked=new HashSet<>();
        for(DtoUse current=root;current!=null&&checked.size()<9&&checked.add(current.owner);current=parent(current)){
            Type owner=current.owner;
            for(MethodTree method:owner.methods){
                if(!field.getName().equals(beanName(method,direction)))continue;
                AnnotationTree property=owner.u.ann(method.getModifiers(),"com.fasterxml.jackson.annotation.JsonProperty");
                AnnotationTree ignore=owner.u.ann(method.getModifiers(),"com.fasterxml.jackson.annotation.JsonIgnore");
                ExpressionTree exclusion=AnnotationValues.argument(ignore,"value");
                if(ignore!=null){
                    if(exclusion==null||exclusion instanceof LiteralTree&&Boolean.TRUE.equals(((LiteralTree)exclusion).getValue()))access.ignored=true;
                    else if(!(exclusion instanceof LiteralTree)||!Boolean.FALSE.equals(((LiteralTree)exclusion).getValue()))access.conflict=true;
                }
                if(property==null&&direction==Direction.RESPONSE&&!method.getModifiers().getFlags().contains(Modifier.PUBLIC))continue;
                Tree syntax=direction==Direction.REQUEST?method.getParameters().get(0).getType():method.getReturnType();
                String methodType=types.resolve(owner.u,syntax.toString(),types.lexicalTypes(owner,method,current.arguments),0);
                if(type==null||!type.equals(methodType)||access.present){access.conflict=true;continue;}
                access.present=true;access.property=property;access.owner=owner.u;
            }
            if(access.present||access.conflict||access.ignored)break;
        }
        return access;
    }
    private static String fieldVisibility(Type owner){
        AnnotationTree annotation=owner.u.ann(owner.c.getModifiers(),"com.fasterxml.jackson.annotation.JsonAutoDetect");
        if(annotation==null)return "PUBLIC_ONLY";
        for(ExpressionTree argument:annotation.getArguments())
            if(!(argument instanceof AssignmentTree)||!((AssignmentTree)argument).getVariable().toString().equals("fieldVisibility"))return null;
        ExpressionTree value=AnnotationValues.argument(annotation,"fieldVisibility");
        if(value==null)return "PUBLIC_ONLY";
        if(!(value instanceof MemberSelectTree))return null;
        MemberSelectTree member=(MemberSelectTree)value;
        String qualifier=qualifiedName(member.getExpression(),0);
        if(qualifier==null||!owner.u.resolve(qualifier).equals("com.fasterxml.jackson.annotation.JsonAutoDetect.Visibility"))return null;
        String visibility=member.getIdentifier();
        return Arrays.asList("ANY","NONE","PUBLIC_ONLY","NON_PRIVATE","PROTECTED_AND_PUBLIC","DEFAULT").contains(visibility)?visibility:null;
    }
    private static boolean visible(String visibility,Set<Modifier> flags){
        if("ANY".equals(visibility))return true;
        if("NONE".equals(visibility))return false;
        return flags.contains(Modifier.PUBLIC)||"NON_PRIVATE".equals(visibility)&&!flags.contains(Modifier.PRIVATE)
                ||"PROTECTED_AND_PUBLIC".equals(visibility)&&flags.contains(Modifier.PROTECTED);
    }
    private enum Access { AUTO, READ_ONLY, WRITE_ONLY, READ_WRITE }
    private static Access accessMode(Unit unit,ExpressionTree expression){
        if(!(expression instanceof MemberSelectTree))return null;
        MemberSelectTree mode=(MemberSelectTree)expression;
        if(!(mode.getExpression() instanceof MemberSelectTree))return null;
        MemberSelectTree qualifier=(MemberSelectTree)mode.getExpression();
        if(!qualifier.getIdentifier().equals("Access"))return null;
        String owner=qualifiedName(qualifier.getExpression(),0);
        if(owner==null||!(owner.equals("com.fasterxml.jackson.annotation.JsonProperty")||owner.equals("JsonProperty")&&unit.resolve(owner).equals("com.fasterxml.jackson.annotation.JsonProperty")))return null;
        try{return Access.valueOf(mode.getIdentifier());}catch(IllegalArgumentException unknown){return null;}
    }
    private static String qualifiedName(ExpressionTree expression,int depth){
        if(depth>8)return null;
        if(expression instanceof IdentifierTree)return ((IdentifierTree)expression).getName();
        if(!(expression instanceof MemberSelectTree))return null;
        MemberSelectTree member=(MemberSelectTree)expression;
        String base=qualifiedName(member.getExpression(),depth+1);return base==null?null:base+"."+member.getIdentifier();
    }
    /** Jackson 기본 Bean 규칙으로 확인 가능한 속성 이름을 반환한다. */
    private static String beanName(MethodTree method,Direction direction){
        if(method.getModifiers().getFlags().contains(Modifier.STATIC)||method.getReturnType()==null)return null;
        String name=method.getName().toString(),suffix=null,type=method.getReturnType().toString();
        if(direction==Direction.RESPONSE&&method.getParameters().isEmpty()&&!type.equals("void")){
            if(name.matches("get[A-Z].*"))suffix=name.substring(3);else if(name.matches("is[A-Z].*")&&type.matches("boolean|Boolean|java[.]lang[.]Boolean"))suffix=name.substring(2);
        }else if(direction==Direction.REQUEST&&method.getParameters().size()==1&&name.matches("set[A-Z].*"))suffix=name.substring(3);
        return suffix==null?null:suffix.length()>1&&Character.isUpperCase(suffix.charAt(1))?suffix:Character.toLowerCase(suffix.charAt(0))+suffix.substring(1);
    }
    /** 클래스의 명시 문자열 제외 목록과 방향별 허용 플래그만 처리한다. 동적 이름·설정은 미해결이다. */
    private static Set<String> classIgnoredProperties(Type owner,Direction direction){
        AnnotationTree annotation=owner.u.ann(owner.c.getModifiers(),"com.fasterxml.jackson.annotation.JsonIgnoreProperties");
        if(annotation==null)return Collections.emptySet();Set<String> names=new LinkedHashSet<>();
        boolean allowGet=false,allowSet=false;Set<String> seen=new HashSet<>();
        for(ExpressionTree expression:annotation.getArguments()){
            if(!seen.add(expression instanceof AssignmentTree?((AssignmentTree)expression).getVariable().toString():"value"))return null;
            if(expression instanceof AssignmentTree){AssignmentTree assignment=(AssignmentTree)expression;String key=assignment.getVariable().toString();
                if(!Arrays.asList("value","ignoreUnknown","allowGetters","allowSetters").contains(key))return null;
                if(!key.equals("value")){ExpressionTree value=assignment.getExpression();if(!(value instanceof LiteralTree)||!(((LiteralTree)value).getValue() instanceof Boolean))return null;
                    if(key.equals("allowGetters"))allowGet=Boolean.TRUE.equals(((LiteralTree)value).getValue());if(key.equals("allowSetters"))allowSet=Boolean.TRUE.equals(((LiteralTree)value).getValue());continue;}
            }
            for(ExpressionTree value:AnnotationValues.elements(expression instanceof AssignmentTree?((AssignmentTree)expression).getExpression():expression)){String name=literal(value);if(name==null||name.isEmpty()||name.length()>200||!WireNamePolicy.safe(name)||name.matches(".*[\\p{Cntrl}].*"))return null;names.add(name);}
        }
        if(direction==Direction.RESPONSE&&allowGet||direction==Direction.REQUEST&&allowSet)return Collections.emptySet();return names;
    }
    /** 내장 처리 계약 밖의 Jackson 직렬화 변경은 보수적으로 미해결로 둔다. */
    private static boolean complexJackson(Unit u,ModifiersTree mods){return complexJackson(u,mods,false);}
    private static boolean complexJackson(Unit u,ModifiersTree mods,boolean classLevel){
        for(AnnotationTree a:mods.getAnnotations()){
            String n=u.name(a.getAnnotationType());
            if(n.matches("(?:lombok\\.)?(?:Data|Getter|Setter|Value|Builder|Jacksonized)")
                    ||n.equals("lombok.extern.jackson.Jacksonized"))return true;
            if(n.startsWith("com.fasterxml.jackson.")&&!n.equals("com.fasterxml.jackson.annotation.JsonProperty")&&!n.equals("com.fasterxml.jackson.annotation.JsonIgnore")
                    &&!(classLevel&&Arrays.asList("com.fasterxml.jackson.annotation.JsonIgnoreProperties","com.fasterxml.jackson.annotation.JsonAutoDetect").contains(n)))return true;
        }
        return false;
    }
}
