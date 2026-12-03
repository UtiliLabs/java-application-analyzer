package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.util.*;
import java.util.function.*;

/** Independent inventory of explicit Spring request-body parameter declarations.
 * Route extraction evaluates the inventory; skipped declarations remain unresolved.
 * This is static declaration coverage, not a claim about runtime binding or authorization. */
final class RequestBodyRuleCoverage {
    static final String RULE="API_MASS_ASSIGNMENT";
    static final String VALIDATION_RULE="API_VALIDATION";
    private static final String ANNOTATION="org.springframework.web.bind.annotation.RequestBody";
    private final Settings settings;
    private static final class Target {
        final String symbol,ordinal,evidence;
        Target(String symbol,String ordinal,String evidence){this.symbol=symbol;this.ordinal=ordinal;this.evidence=evidence;}
        RuleSiteFact fact(RuleSiteFact.State state){return fact(RULE,state);}
        RuleSiteFact fact(String rule,RuleSiteFact.State state){return new RuleSiteFact(rule,symbol,ordinal,evidence,state);}
    }
    /** 필드 제약과 바인딩 검증 선언을 대조하고 실제 활성 검증은 수동 확인으로 남긴다. */
    void validation(VariableTree declaration,boolean shapeKnown,boolean guarded,SemanticEntry route,String discriminator,FindingScope scope){
        Target target=targets.get(declaration);
        if(target==null){incomplete=true;return;}
        boolean enabled=settings.enabled(VALIDATION_RULE);
        RuleSiteFact fact=target.fact(VALIDATION_RULE,!enabled?RuleSiteFact.State.DISABLED:
                shapeKnown?RuleSiteFact.State.EVALUATED:RuleSiteFact.State.UNRESOLVED);
        visits.merge(fact.id,fact,RuleSiteFact::merge);
        route.ruleSites.merge(fact.id,fact,RuleSiteFact::merge);
        if(enabled&&shapeKnown&&!guarded&&route.fieldFacts.stream().anyMatch(field->field.direction.equals("REQ")
                &&field.location.equals("body")&&!field.path.isEmpty()&&!field.validations.isEmpty()))
            SecurityRules.link(route,SecurityRules.candidateEntry(VALIDATION_RULE,target.evidence,discriminator,scope));
    }
    private final Map<VariableTree,Target> targets=new IdentityHashMap<>();
    private final Map<String,RuleSiteFact> visits=new TreeMap<>();
    private boolean incomplete;
    RequestBodyRuleCoverage(Settings settings){this.settings=Objects.requireNonNull(settings);}
    void reset(){targets.clear();visits.clear();incomplete=false;}
    void enumerate(List<Type> types,BiFunction<Type,MethodTree,String> methodKey){
        Set<String> ids=new HashSet<>();Set<Tree> covered=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
        for(Type owner:types)for(MethodTree method:owner.methods){
            String symbol=StableId.of("SYMBOL",methodKey.apply(owner,method));
            for(int i=0;i<method.getParameters().size();i++){
                VariableTree parameter=method.getParameters().get(i);
                AnnotationTree annotation=owner.u.ann(parameter.getModifiers(),ANNOTATION);
                if(annotation==null)continue;
                covered.add(annotation);
                Target target=new Target(symbol,"PARAMETER:"+i,owner.u.loc(parameter));
                if(!ids.add(target.fact(RuleSiteFact.State.UNRESOLVED).id))incomplete=true;
                targets.put(parameter,target);
            }
        }
        // Audit unindexed nested classes and unresolvable annotation names independently.
        Set<Unit> units=Collections.newSetFromMap(new IdentityHashMap<Unit,Boolean>());
        for(Type owner:types)if(units.add(owner.u)){
            Deque<Tree> pending=new ArrayDeque<>();pending.add(owner.u.tree);
            Set<Tree> seen=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
            while(!pending.isEmpty()){
                if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
                Tree node=pending.removeFirst();if(!seen.add(node)||node instanceof ImportTree)continue;
                if(node instanceof AnnotationTree&&!covered.contains(node)){
                    String name=owner.u.name(((AnnotationTree)node).getAnnotationType());
                    if(name.equals(ANNOTATION)||name.equals("RequestBody"))incomplete=true;
                }
                pending.addAll(node.children());
            }
        }
    }
    /** Preserve existing positive evidence even if the declaration type is ambiguous.
     * Ambiguity, an external type, or an unvisited route cannot certify no risk. */
    void evaluate(VariableTree declaration, List<Type> types,
                  boolean knownScalar, SemanticEntry route, String location,String discriminator,FindingScope scope){
        boolean risk=types.stream().anyMatch(type->entity(type)==Decision.RISK);
        Target target=targets.get(declaration);
        if(target==null)incomplete=true;
        else {
            boolean known=types.size()==1&&entity(types.get(0))!=Decision.UNRESOLVED||types.isEmpty()&&knownScalar;
            RuleSiteFact site=target.fact(
                    !settings.enabled(RULE)?RuleSiteFact.State.DISABLED:known?RuleSiteFact.State.EVALUATED:RuleSiteFact.State.UNRESOLVED);
            visits.merge(site.id,site,RuleSiteFact::merge);route.ruleSites.merge(site.id,site,RuleSiteFact::merge);
        }
        if(risk&&settings.enabled(RULE))SecurityRules.link(route,SecurityRules.candidateEntry(RULE,location,discriminator,scope));
    }
    private enum Decision { RISK, NOT_DETECTED, UNRESOLVED }
    /** Entity classification does not depend on whether its SQL mapping was successful. */
    private static Decision entity(Type type){
        boolean unresolved=false;
        for(AnnotationTree annotation:type.c.getModifiers().getAnnotations()){
            String name=type.u.name(annotation.getAnnotationType());
            if(name.equals("javax.persistence.Entity")||name.equals("jakarta.persistence.Entity"))return Decision.RISK;
            if(name.equals("Entity"))unresolved=true;
        }
        return unresolved?Decision.UNRESOLVED:Decision.NOT_DETECTED;
    }
    Collection<RuleSiteFact> sites(){
        Map<String,RuleSiteFact> result=new TreeMap<>(visits);
        for(Target target:targets.values())for(String rule:Arrays.asList(RULE,VALIDATION_RULE)){
            RuleSiteFact fact=target.fact(rule,settings.enabled(rule)?RuleSiteFact.State.UNRESOLVED:RuleSiteFact.State.DISABLED);
            result.putIfAbsent(fact.id,fact);
        }
        return Collections.unmodifiableCollection(result.values());
    }
    RuleScopeProof proof(String rule,boolean inputComplete){Set<String> ids=new TreeSet<>();for(Target target:targets.values())ids.add(target.fact(rule,RuleSiteFact.State.UNRESOLVED).id);return new RuleScopeProof(rule,"EXPLICIT_SPRING_REQUEST_BODY_DECLARATIONS",ids,inputComplete&&!incomplete);}
}
