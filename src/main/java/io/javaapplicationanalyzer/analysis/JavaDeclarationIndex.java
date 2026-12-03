package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;

import io.javaapplicationanalyzer.model.*;
import java.util.*;

/** 한 실행에서 한 번 수집한 AST 선언과 모듈별 가시성의 공통 색인. 분석 규칙 및 출력과 독립된다. */
final class JavaDeclarationIndex {
    /** 파싱한 파일의 이름 해석에 필요한 선언 정보만 유지한다. */
    static final class Unit {
        final SourceFile file; final CompilationUnitTree tree; final JavaAstParser.Parsed parsed;
        final Set<String> knownExternal; final Map<String,String> imports=new HashMap<>(); final Set<String> wildcard=new LinkedHashSet<>(); Set<String> known=Collections.emptySet(); final String pkg; String module="";
        final Map<String,Set<String>> staticMembers=new LinkedHashMap<>();
        final Set<String> staticWildcards=new LinkedHashSet<>();
        Unit(SourceFile f,JavaAstParser.Parsed parsed,Set<String> knownExternal){
            this.knownExternal=knownExternal;this.parsed=parsed;file=f;tree=parsed.tree;
            pkg=tree.getPackageName()==null?"":tree.getPackageName().toString();
            for(ImportTree declaration:tree.getImports()){
                String name=declaration.getQualifiedIdentifier().toString();
                int dot=name.lastIndexOf('.');
                if(dot<0)continue;
                String owner=name.substring(0,dot),member=name.substring(dot+1);
                if(declaration.isStatic()){
                    if(member.equals("*"))staticWildcards.add(owner);
                    else staticMembers.computeIfAbsent(member,key->new LinkedHashSet<>()).add(owner);
                }else if(member.equals("*"))wildcard.add(owner);
                else imports.put(member,name);
            }
        }
        /** 명시적 import만 확정하며 wildcard는 후보로 남긴다. */
        String name(Tree t){return resolve(t.toString());}
        /** 소스에 정의된 동명 타입을 우선하고 알려진 wildcard 후보가 하나일 때만 사용한다. */
        String resolve(String n){int dot=n.indexOf('.');if(dot>=0){String first=n.substring(0,dot);String imported=imports.get(first);if(imported!=null)return imported+n.substring(dot);String same=pkg.isEmpty()?n:pkg+"."+n;return known.contains(same)?same:n;}if(imports.containsKey(n))return imports.get(n);String own=pkg.isEmpty()?n:pkg+"."+n;if(known.contains(own))return own;Set<String> choices=new HashSet<>();for(String prefix:wildcard){String candidate=prefix+"."+n;if(known.contains(candidate)||knownExternal.contains(candidate))choices.add(candidate);}return choices.size()==1?choices.iterator().next():n;}

        /** 파서가 제공한 상대 파일명과 줄 번호. 원본 코드 전문은 출력하지 않는다. */
        String loc(Tree t){long line=parsed.line(t);return file.relativePath+":"+(line<0?"?":line);}
        /** 어노테이션 이름이 해당 프레임워크에 속하는지 검사한다. */
        AnnotationTree ann(ModifiersTree mods,String fq){for(AnnotationTree a:mods.getAnnotations())if(name(a.getAnnotationType()).equals(fq))return a;return null;}
    }
    /** 타입의 선언과 원래 파일을 함께 보관한다. */
    static final class Type {
        final Unit u;final ClassTree c;final String localName,fq;
        final List<MethodTree> methods;final List<VariableTree> fields;
        private final Map<String,List<MethodTree>> methodsByName;
        Type(Unit u,ClassTree c,String localName){
            this.u=u;this.c=c;this.localName=localName;fq=(u.pkg.isEmpty()?"":u.pkg+".")+localName;
            List<MethodTree> ms=new ArrayList<>();List<VariableTree> fs=new ArrayList<>();Map<String,List<MethodTree>> names=new HashMap<>();
            for(Tree child:c.getMembers())if(child instanceof MethodTree){MethodTree m=(MethodTree)child;ms.add(m);names.computeIfAbsent(m.getName(),k->new ArrayList<>()).add(m);}else if(child instanceof VariableTree)fs.add((VariableTree)child);
            for(Map.Entry<String,List<MethodTree>> e:names.entrySet())e.setValue(Collections.unmodifiableList(e.getValue()));methodsByName=Collections.unmodifiableMap(names);
            methods=Collections.unmodifiableList(ms);fields=Collections.unmodifiableList(fs);
        }
        List<MethodTree> namedMethods(String name){return methodsByName.getOrDefault(name,Collections.emptyList());}
    }
    /** 명시 정적 멤버 및 암묵 정적 타입만 색인한다. 비정적 내부/지역 클래스는 진단으로 남긴다. */
    private static void collectTypes(Unit u,ClassTree c,String name,List<Type> pending,int depth){
        if(depth>16||pending.size()>=10000)throw new IllegalArgumentException("nested type limit");
        pending.add(new Type(u,c,name));
        for(Tree child:c.getMembers())if(child instanceof ClassTree){ClassTree nested=(ClassTree)child;String kind=nested.getKind().name();
            if(nested.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.STATIC)||c.getKind()==Tree.Kind.INTERFACE||c.getKind()==Tree.Kind.ANNOTATION_TYPE||Arrays.asList("INTERFACE","ENUM","ANNOTATION_TYPE","RECORD").contains(kind))collectTypes(u,nested,name+"."+nested.getSimpleName(),pending,depth+1);
        }
    }
    private final ProjectStructure project;
    private final Set<String> externalTypes;
    private final Map<String,List<Type>> byName=new HashMap<>();
    private final List<Type> ordered=new ArrayList<>();
    private final Map<MethodTree,Type> methodOwners=new IdentityHashMap<>();
    private final Map<SourceFile.Scope,Map<String,Map<String,List<Type>>>> scopes=new EnumMap<>(SourceFile.Scope.class);
    private boolean sealed;
    JavaDeclarationIndex(ProjectStructure project,Set<String> externalTypes){this.project=Objects.requireNonNull(project);this.externalTypes=Collections.unmodifiableSet(new HashSet<>(externalTypes));}
    /** 파일 전체 파싱에 성공한 뒤 한 번만 선언을 등록한다. */
    void add(SourceFile file,List<JavaAstParser.Parsed> parsedUnits){
        if(sealed)throw new IllegalStateException("sealed index");List<Type> pending=new ArrayList<>();
        for(JavaAstParser.Parsed parsed:parsedUnits){Unit u=new Unit(file,parsed,externalTypes);u.module=project.modulePath(file.relativePath);for(Tree t:parsed.tree.getTypeDecls())if(t instanceof ClassTree)collectTypes(u,(ClassTree)t,((ClassTree)t).getSimpleName().toString(),pending,0);}
        for(Type t:pending){
            byName.computeIfAbsent(t.fq,k->new ArrayList<>()).add(t);
            ordered.add(t);
            for(MethodTree method:t.methods)methodOwners.put(method,t);
        }
    }
    /** 선언 수집 후 가시성을 고정한다. 모듈 별 이름 집합은 동일 객체를 공유한다. */
    void seal(){
        Map<String,Set<String>> mainNames=new HashMap<>(),testNames=new HashMap<>(),visibleMain=new HashMap<>(),visibleTest=new HashMap<>();
        for(Type t:ordered)(t.u.file.scope==SourceFile.Scope.MAIN?mainNames:testNames).computeIfAbsent(t.u.module,k->new HashSet<>()).add(t.fq);
        for(Type t:ordered){
            Set<String> main=visibleMain.computeIfAbsent(t.u.module,module->{
                Set<String> names=new HashSet<>();
                for(String visible:project.visibleModules(module))names.addAll(mainNames.getOrDefault(visible,Collections.emptySet()));
                return Collections.unmodifiableSet(names);
            });
            t.u.known=t.u.file.scope==SourceFile.Scope.MAIN?main:visibleTest.computeIfAbsent(t.u.module,module->{
                Set<String> names=new HashSet<>(main);
                names.addAll(testNames.getOrDefault(module,Collections.emptySet()));
                return Collections.unmodifiableSet(names);
            });
        }
        sealed=true;
    }
    List<Type> types(){return Collections.unmodifiableList(ordered);}
    boolean visible(Unit from,Unit to){
        return from.file.scope.canSee(to.file.scope,from.module.equals(to.module))
                &&project.visible(from.module,to.module);
    }
    Type owner(MethodTree method){return methodOwners.get(method);}
    /** 명시 import가 없다면 알려진 정적 멤버들의 유일한 소유자만 선택한다. 미확정 wildcard는 충돌 후보로 남긴다. */
    String importedValueOwner(Unit unit,String member,String platformOwner){
        Set<String> candidates=new LinkedHashSet<>(unit.staticMembers.getOrDefault(member,Collections.emptySet()));
        if(candidates.isEmpty())for(String owner:unit.staticWildcards){
            List<Type> types=lookup(unit,owner);
            if(owner.equals(platformOwner)||types.size()!=1||types.get(0).fields.stream().anyMatch(field->field.getName().equals(member)))
                candidates.add(owner);
        }
        return candidates.size()==1?candidates.iterator().next():null;
    }
    boolean shadowsValue(Type type,String member){
        Set<Type> seen=Collections.newSetFromMap(new IdentityHashMap<Type,Boolean>());
        Deque<Type> pending=new ArrayDeque<>();pending.add(type);
        while(!pending.isEmpty()&&seen.size()<64){
            Type owner=pending.removeFirst();if(!seen.add(owner))continue;
            if(owner.fields.stream().anyMatch(field->field.getName().equals(member)))return true;
            Tree parent=owner.c.getExtendsClause();
            if(parent!=null)pending.addAll(lookup(owner.u,owner.u.resolve(parent.toString())));
            for(Tree contract:owner.c.getImplementsClause())pending.addAll(lookup(owner.u,owner.u.resolve(contract.toString())));
            if(owner.localName.contains("."))pending.addAll(lookup(owner.u,owner.fq.substring(0,owner.fq.lastIndexOf('.'))));
        }
        return false;
    }
    /** 동일 모듈 우선, 확인된 모듈 가시성만 이용한다. 모호 후보는 모두 반환한다. */
    List<Type> lookup(Unit unit,String name){
        if(!sealed)throw new IllegalStateException("unsealed index");if(unit==null||name==null)return Collections.emptyList();
        List<Type> declarations=byName.get(name);
        if(declarations==null)return Collections.emptyList();
        // 소스에서 읽은 임의의 미해결 이름을 캐시에 쌓지 않는다. 적중 결과도 모듈별로 제한한다.
        Map<String,List<Type>> scope=scopes.computeIfAbsent(unit.file.scope,k->new HashMap<>()).computeIfAbsent(unit.module,k->new LinkedHashMap<String,List<Type>>(64,0.75f,true){
            @Override protected boolean removeEldestEntry(Map.Entry<String,List<Type>> eldest){return size()>1024;}
        });
        return scope.computeIfAbsent(name,key->{
            List<Type> test=new ArrayList<>(),local=new ArrayList<>(),visible=new ArrayList<>();
            for(Type declaration:declarations){
                boolean sameModule=unit.module.equals(declaration.u.module);
                if(!unit.file.scope.canSee(declaration.u.file.scope,sameModule))continue;
                if(declaration.u.file.scope==SourceFile.Scope.TEST)test.add(declaration);
                else if(sameModule)local.add(declaration);
                else if(project.visible(unit.module,declaration.u.module))visible.add(declaration);
            }
            return Collections.unmodifiableList(!test.isEmpty()?test:local.isEmpty()?visible:local);
        });
    }
    /** 실제 호출 모델과 동일한 메서드 ID를 사용한다. 타입/필드/파라미터는 선언 ID로 분리한다. */
    List<SymbolFact> snapshot(List<Diagnostic> diagnostics){
        List<SymbolFact> out=new ArrayList<>();Set<String> ids=new HashSet<>();
        for(Type t:ordered){String file=t.u.file.relativePath,mod=t.u.module,typeId=StableId.of("SYMBOL",file,t.fq,"TYPE");Confidence confidence=Confidence.CONFIRMED;
            List<String> parents=new ArrayList<>();if(t.c.getExtendsClause()!=null)parents.add(declared(t.c.getExtendsClause()));for(Tree p:t.c.getImplementsClause())parents.add(declared(p));
            append(out,ids,diagnostics,new SymbolFact(typeId,"",SymbolFact.Kind.TYPE,mod,file,t.fq,t.c.getKind().name(),t.fq,t.u.loc(t.c),confidence,parents));
            for(VariableTree f:t.fields){String name=f.getName().toString();append(out,ids,diagnostics,new SymbolFact(StableId.of("SYMBOL",typeId,"FIELD",name),typeId,SymbolFact.Kind.FIELD,mod,file,name,"",declared(f.getType()),t.u.loc(f),confidence,Collections.emptyList()));}
            for(MethodTree m:t.methods){String id=StableId.of("SYMBOL",DeclarationIdentity.method(file,t.u.pkg,t.localName,m)),name=m.getName().toString();FindingScope scope=DeclarationScope.of(file,t.fq,m);String signature=scope.methodSignature;
                append(out,ids,diagnostics,new SymbolFact(id,typeId,m.getReturnType()==null?SymbolFact.Kind.CONSTRUCTOR:SymbolFact.Kind.METHOD,mod,file,name,signature,declared(m.getReturnType()),t.u.loc(m),signature.isEmpty()?Confidence.PARTIAL:confidence,Collections.emptyList()));
                int position=0;for(VariableTree v:m.getParameters())append(out,ids,diagnostics,new SymbolFact(StableId.of("SYMBOL",id,"PARAMETER",Integer.toString(position++)),id,SymbolFact.Kind.PARAMETER,mod,file,v.getName().toString(),"",declared(v.getType()),t.u.loc(v),confidence,Collections.emptyList()));
            }
        }
        return Collections.unmodifiableList(out);
    }
    private static String declared(Tree tree){String text=DeclarationScope.type(tree,0);return text==null?"":text;}
    private static void append(List<SymbolFact> out,Set<String> ids,List<Diagnostic> diagnostics,SymbolFact fact){
        if(!ids.add(fact.id)){diagnostics.add(new Diagnostic("SYMBOL_COLLISION",fact.file,Confidence.UNRESOLVED,"동일 선언 식별자 충돌","중복 타입 또는 메서드 선언을 검토하세요."));return;}out.add(fact);
    }
}
