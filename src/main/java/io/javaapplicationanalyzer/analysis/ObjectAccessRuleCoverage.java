package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.FieldFact;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.util.*;
import java.util.function.BiFunction;

/** Inventory explicit request identifier declarations independently of SQL findings.
 * Evaluation uses the executed argument origin and the bound SQL column, never
 * a proof of the runtime authorization policy or actual argument binding. */
final class ObjectAccessRuleCoverage {
    static final String RULE="API_OBJECT_ACCESS";
    private static final String PREFIX="org.springframework.web.bind.annotation.";
    private final Settings settings;
    private final Map<VariableTree,Target> targets=new IdentityHashMap<>();
    private final Map<String,RuleSiteFact> visits=new TreeMap<>();
    private boolean incomplete;
    private boolean javaComplete;
    ObjectAccessRuleCoverage(Settings settings){this.settings=Objects.requireNonNull(settings);}
    static boolean identifier(String name){return name.matches("(?i)(id|[A-Za-z][A-Za-z0-9_]*Id|[A-Za-z][A-Za-z0-9_]*_id)");}
    static final class Target {
        final String symbol,ordinal,evidence;
        Target(String symbol,String ordinal,String evidence){this.symbol=symbol;this.ordinal=ordinal;this.evidence=evidence;}
        RuleSiteFact fact(RuleSiteFact.State state){return new RuleSiteFact(RULE,symbol,ordinal,evidence,state);}
    }
    void enumerate(List<Type> types,BiFunction<Type,MethodTree,String> methodKey){
        Set<Tree> covered=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
        Set<String> ids=new HashSet<>();
        for(Type owner:types)for(MethodTree method:owner.methods){
            String symbol=StableId.of("SYMBOL",methodKey.apply(owner,method));
            for(int i=0;i<method.getParameters().size();i++){
                VariableTree parameter=method.getParameters().get(i);
                AnnotationTree path=owner.u.ann(parameter.getModifiers(),PREFIX+"PathVariable"),query=owner.u.ann(parameter.getModifiers(),PREFIX+"RequestParam");
                if(path==null&&query==null)continue;
                if(path!=null)covered.add(path);if(query!=null)covered.add(query);
                String source=parameter.getName().toString();
                String wire=JavaAnalysisSession.requestWireName(path==null?query:path,source);
                if(!identifier(source)&&(wire==null||!identifier(wire)))continue;
                Target target=new Target(symbol,"IDENTIFIER:"+i,owner.u.loc(parameter));
                if(!ids.add(target.fact(RuleSiteFact.State.UNRESOLVED).id))incomplete=true;
                targets.put(parameter,target);
            }
        }
        Set<Unit> units=Collections.newSetFromMap(new IdentityHashMap<Unit,Boolean>());
        for(Type owner:types)if(units.add(owner.u)){
            Deque<Tree> pending=new ArrayDeque<>();pending.add(owner.u.tree);Set<Tree> seen=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
            while(!pending.isEmpty()){
                if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
                Tree node=pending.removeFirst();if(!seen.add(node)||node instanceof ImportTree)continue;
                if(node instanceof AnnotationTree&&!covered.contains(node)){
                    String name=owner.u.name(((AnnotationTree)node).getAnnotationType());
                    if(Arrays.asList("PathVariable","RequestParam",PREFIX+"PathVariable",PREFIX+"RequestParam").contains(name))incomplete=true;
                }
                pending.addAll(node.children());
            }
        }
    }
    void unsupportedRoute(){incomplete=true;}
    void javaScope(boolean complete){javaComplete=complete;}
    /** Route binding connects the independent declaration to the typed field.
     * Missing visits, unknown names and unsupported inherited identities remain unresolved. */
    void bind(VariableTree declaration,FieldFact field,SemanticEntry api){
        Target target=targets.get(declaration);
        if(target==null){if(applies(field))incomplete=true;return;}
        if(Arrays.asList("form","multipart").contains(field.location)){publish(target,api,true);return;}
        if(!Arrays.asList("path","query").contains(field.location)){publish(target,api,false);return;}
        if(api.objectAccessTargets.put(field.id,target)!=null)incomplete=true;
    }
    private RuleSiteFact fact(Target target,boolean known){return target.fact(!settings.enabled(RULE)?RuleSiteFact.State.DISABLED:known?RuleSiteFact.State.EVALUATED:RuleSiteFact.State.UNRESOLVED);}
    private void publish(Target target,SemanticEntry api,boolean known){RuleSiteFact site=fact(target,known);api.ruleSites.merge(site.id,site,RuleSiteFact::merge);visits.merge(site.id,site,RuleSiteFact::merge);}
    /** Evaluate all selected declaration candidates after the link stage. A positive
     * name match is kept even when another relation is incomplete. */
    void evaluate(SemanticEntry api,boolean relationsComplete,boolean sqlScopeComplete){
        boolean complete=relationsComplete&&sqlScopeComplete&&!api.mapperTraceIncomplete&&api.dispatchFacts.isEmpty();
        for(Map.Entry<String,Target> field:api.objectAccessTargets.entrySet()){
            boolean present=api.fieldFacts.stream().anyMatch(f->f.id.equals(field.getKey())&&applies(f));
            publish(field.getValue(),api,complete&&present);
        }
    }
    static boolean applies(FieldFact field){
        String wire=field.path.substring(field.path.lastIndexOf('.')+1);
        return field.direction.equals("REQ")&&Arrays.asList("path","query","body").contains(field.location)
                &&(identifier(field.sourceName)||identifier(wire));
    }
    /** 이름/위치 바인딩은 공통 필드 ID와 확인된 조건 역할에서 같은 규칙으로 합류한다. */
    static void bindingFinding(SemanticEntry api,SemanticEntry sql,String fieldId,SqlFact.ColumnUse use,String binding,String evidence){
        if(api.domain!=SemanticEntry.Domain.API||fieldId.isEmpty()||!use.role.condition())return;
        for(FieldFact field:api.fieldFacts)if(field.id.equals(fieldId)&&applies(field)){
            SemanticEntry issue=SecurityRules.candidateEntry(RULE,field.evidence,
                    api.get("API_ID")+":"+sql.get("ENTRY_ID")+":"+field.id+":"+use.column+":"+binding,field.sourceScope);
            issue.add("REASONS",issue.get("ENTRY_ID")+": 요청 식별자 "+field.path+" / "+binding
                    +" / 조건 컬럼 "+use.column+" / 업무 인가 미확인 / "+evidence);
            SecurityRules.link(api,issue);
        }
    }
    Collection<RuleSiteFact> sites(){Map<String,RuleSiteFact> result=new TreeMap<>(visits);for(Target target:targets.values()){RuleSiteFact site=fact(target,false);result.putIfAbsent(site.id,site);}return Collections.unmodifiableCollection(result.values());}
    RuleScopeProof proof(boolean sqlScopeComplete){Set<String> expected=new TreeSet<>();for(Target target:targets.values())expected.add(target.fact(RuleSiteFact.State.UNRESOLVED).id);return new RuleScopeProof(RULE,"EXPLICIT_REQUEST_IDENTIFIER_DECLARATIONS",expected,javaComplete&&sqlScopeComplete&&!incomplete);}
}
