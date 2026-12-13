package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.util.*;
import java.util.function.BiFunction;

/** Shared declaration inventory and response rule evaluators. A return
 * that was not reached, or whose origin/body/media is unknown, remains unresolved.
 * This scope cannot prove runtime rendering or the safety of a transformation. */
final class ResponseRuleCoverage {
    static final String HTML_RULE="XSS_HTML_RETURN", EXCESS_RULE="API_EXCESS_DATA";
    enum Media { HTML, OTHER, UNKNOWN }
    private final Settings settings;
    private static final class Target {
        final String rule,symbol,ordinal,evidence;
        Target(String rule,String symbol,String ordinal,String evidence){this.rule=rule;this.symbol=symbol;this.ordinal=ordinal;this.evidence=evidence;}
        RuleSiteFact fact(RuleSiteFact.State state){return new RuleSiteFact(rule,symbol,ordinal,evidence,state);}
    }
    private final Map<MethodTree,List<Target>> methods=new IdentityHashMap<>();
    private final Map<MethodTree,Target> responseDeclarations=new IdentityHashMap<>();
    private final Map<MethodTree,List<ReturnTree>> methodReturns=new IdentityHashMap<>();
    private final Map<ReturnTree,Target> returns=new IdentityHashMap<>();
    private final Map<String,RuleSiteFact> observed=new TreeMap<>();
    private final Set<String> expected=new TreeSet<>(), expectedExcess=new TreeSet<>();
    private boolean incomplete;
    ResponseRuleCoverage(Settings settings){this.settings=Objects.requireNonNull(settings);}
    void reset(){methods.clear();responseDeclarations.clear();methodReturns.clear();returns.clear();observed.clear();expected.clear();expectedExcess.clear();incomplete=false;}
    void unsupportedRoute(){incomplete=true;}
    private void register(List<Target> targets,Target target){targets.add(target);if(!expected.add(target.fact(RuleSiteFact.State.UNRESOLVED).id))incomplete=true;}
    void enumerate(List<Type> types,SpringRouteAnalyzer routes,BiFunction<Type,MethodTree,String> methodKey){
        Set<Tree> indexed=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
        for(Type owner:types){
            indexed.addAll(owner.c.getModifiers().getAnnotations());
            for(MethodTree method:owner.methods){
                indexed.addAll(method.getModifiers().getAnnotations());
                if(!routes.declaresMapping(owner,method.getModifiers(),true))continue;
                String symbol=StableId.of("SYMBOL",methodKey.apply(owner,method));
                List<Target> targets=new ArrayList<>();methods.put(method,targets);
                List<ReturnTree> returnSites=new ArrayList<>();methodReturns.put(method,returnSites);
                Target response=new Target(EXCESS_RULE,symbol,"RESPONSE_DECLARATION",owner.u.loc(method));responseDeclarations.put(method,response);
                if(!expectedExcess.add(response.fact(RuleSiteFact.State.UNRESOLVED).id))incomplete=true;
                if(method.getBody()==null){register(targets,new Target(HTML_RULE,symbol,"DECLARATION",owner.u.loc(method)));continue;}
                // Traverse only this method's body, not a nested type or lambda's return.
                new TreeScanner<Void,Void>(){
                    int ordinal;
                    @Override public Void visitClass(ClassTree node,Void unused){return null;}
                    @Override public Void visitLambdaExpression(LambdaExpressionTree node,Void unused){return null;}
                    @Override public Void visitReturn(ReturnTree node,Void unused){
                        Target target=new Target(HTML_RULE,symbol,"RETURN:"+(++ordinal),owner.u.loc(node));register(targets,target);returns.put(node,target);returnSites.add(node);return super.visitReturn(node,unused);
                    }
                }.scan(method.getBody(),null);
            }
        }
        // Skipped inner types and unresolved standard mapping annotation names
        // cannot yield a proven empty target set.
        Set<Unit> units=Collections.newSetFromMap(new IdentityHashMap<Unit,Boolean>());
        for(Type owner:types)if(units.add(owner.u)){
            Deque<Tree> pending=new ArrayDeque<>();pending.add(owner.u.tree);Set<Tree> seen=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
            while(!pending.isEmpty()){
                if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
                Tree node=pending.removeFirst();if(!seen.add(node)||node instanceof ImportTree)continue;
                if(node instanceof AnnotationTree){String name=owner.u.name(((AnnotationTree)node).getAnnotationType());
                    if(name.matches("(?:Request|Get|Post|Put|Patch|Delete)Mapping")||!indexed.contains(node)&&name.matches("org\\.springframework\\.web\\.bind\\.annotation\\.(?:Request|Get|Post|Put|Patch|Delete)Mapping"))incomplete=true;
                }
                pending.addAll(node.children());
            }
        }
    }
    private RuleSiteFact fact(Target target,boolean known){return target.fact(!settings.enabled(target.rule)?RuleSiteFact.State.DISABLED:known?RuleSiteFact.State.EVALUATED:RuleSiteFact.State.UNRESOLVED);}
    private void publish(Target target,SemanticEntry row,boolean known){RuleSiteFact site=fact(target,known);row.ruleSites.merge(site.id,site,RuleSiteFact::merge);observed.merge(site.id,site,RuleSiteFact::merge);}
    /** Called only for a compatible, actual scalar response body. Keep the existing
     * candidate identity and policy semantics; known transformed values are not
     * original-input candidates, not certified safe HTML. */
    void scalar(SemanticEntry row,ReturnTree site,DataOrigin origin,boolean string,String location,String discriminator,FindingScope scope,String evidence){
        if(row.responseMedia!=Media.HTML)return;
        Target target=returns.get(site);
        if(target==null)incomplete=true;
        else publish(target,row,!string||origin.state!=DataOrigin.Protection.UNKNOWN&&!origin.hasPolicy());
        if(string&&origin.state==DataOrigin.Protection.ORIGINAL&&!origin.hasPolicy()&&settings.enabled(HTML_RULE)){
            SemanticEntry issue=SecurityRules.candidateEntry(HTML_RULE,location,discriminator,scope);
            issue.add("REASONS",issue.get("ENTRY_ID")+": 요청 원천 "+origin.path+" / 명시 text/html 응답 본문 반환 / "+evidence);
            SecurityRules.link(row,issue);
        }
    }
    /** A literal has no request origin, but only a reached return can use this fact. */
    void literal(SemanticEntry row,ReturnTree site){
        if(row.responseMedia!=Media.HTML)return;
        Target target=returns.get(site);if(target==null)incomplete=true;else publish(target,row,true);
    }
    void unresolved(SemanticEntry row,ReturnTree site){
        if(row.responseMedia!=Media.HTML)return;
        Target target=returns.get(site);if(target==null)incomplete=true;else publish(target,row,false);
    }
    void finish(MethodTree method,SemanticEntry row,boolean flowIncomplete,boolean exitsReconciled){
        List<Target> targets=methods.get(method);
        if(targets==null){incomplete=true;return;}
        // 완료된 종료 집합에 남지 않은 반환은 이 진입점에서 응답을 만들지 않는다.
        // 실제 반환에서 미확인으로 관측한 원천은 제외 처리하지 않는다.
        if(exitsReconciled)for(ReturnTree site:methodReturns.getOrDefault(method,Collections.emptyList()))
            row.responseData.excludedIfUnseen(site);
        for(Target target:targets){RuleSiteFact site=fact(target,false);
            if(row.responseMedia==Media.OTHER)publish(target,row,true);
            else if(flowIncomplete||!row.ruleSites.containsKey(site.id))publish(target,row,exitsReconciled&&row.responseMedia==Media.HTML);
        }
    }
    /** Evaluate the declaration-level excess-response rule from typed field and
     * completed return-origin observations. A known positive survives partial
     * coverage, but does not make an unknown response shape or path complete. */
    void excess(MethodTree method,SemanticEntry row,boolean flowIncomplete,String location,FindingScope scope){
        ResponseDataAssessment data=row.responseData;
        row.put("RES_CLEAR",data.cleartext(methodReturns.get(method),!flowIncomplete&&method.getBody()!=null));
        Target target=responseDeclarations.get(method);
        if(target==null)incomplete=true;
        else publish(target,row,!flowIncomplete&&method.getBody()!=null&&data.complete(methodReturns.get(method)));
        if(data.risk()&&settings.enabled(EXCESS_RULE))SecurityRules.link(row,SecurityRules.candidateEntry(EXCESS_RULE,location,row.get("ENTRY_ID")+":response",scope));
    }
    boolean responseResolved(MethodTree method,SemanticEntry row){
        List<ReturnTree> sites=methodReturns.get(method);
        return sites!=null&&row.responseData.complete(sites);
    }
    Collection<RuleSiteFact> sites(){Map<String,RuleSiteFact> result=new TreeMap<>(observed);for(List<Target> targets:methods.values())for(Target target:targets){RuleSiteFact site=fact(target,false);result.putIfAbsent(site.id,site);}for(Target target:responseDeclarations.values()){RuleSiteFact site=fact(target,false);result.putIfAbsent(site.id,site);}return Collections.unmodifiableCollection(result.values());}
    Map<String,RuleScopeProof> proofs(boolean inputComplete){Map<String,RuleScopeProof> result=new TreeMap<>();result.put(HTML_RULE,new RuleScopeProof(HTML_RULE,"EXPLICIT_SPRING_MAPPING_RETURN_DECLARATIONS",expected,inputComplete&&!incomplete));result.put(EXCESS_RULE,new RuleScopeProof(EXCESS_RULE,"EXPLICIT_SPRING_RESPONSE_DECLARATIONS",expectedExcess,inputComplete&&!incomplete));return Collections.unmodifiableMap(result);}
}
