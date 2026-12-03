package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.util.*;

/** Run-owned inventory of bounded sink declarations. No origin, policy or
 * finding is consulted in target discovery. Unvisited and contradictory
 * observations remain unresolved; the inventory never asserts runtime safety. */
final class SinkRuleCoverage {
    static final Set<String> RULES=Collections.unmodifiableSet(new TreeSet<>(Arrays.asList(
            "SQL_INPUT","PRIVACY_LOG","COMMAND_INPUT","PATH_INPUT","PRIVACY_FILE","PRIVACY_MESSAGE","PRIVACY_CACHE","SSRF_DESTINATION","PRIVACY_TRANSFER")));
    private final Settings settings;
    private static final class Target {
        final Tree site;
        final String rule,symbol,ordinal,location;
        Target(Tree site,String rule,String symbol,String ordinal,String location){this.site=site;this.rule=rule;this.symbol=symbol;this.ordinal=ordinal;this.location=location;}
        RuleSiteFact fact(RuleSiteFact.State state){return new RuleSiteFact(rule,symbol,ordinal,location,state);}
    }
    private final Map<Tree,List<Target>> targets=new IdentityHashMap<>();
    private final Map<String,List<Target>> methods=new HashMap<>();
    private final Map<String,Target> byId=new HashMap<>();
    private final Map<String,RuleSiteFact> observed=new TreeMap<>();
    private final Map<String,Set<String>> expected=new TreeMap<>();
    private final Set<Tree> classified=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
    private final Set<String> incomplete=new TreeSet<>();
    SinkRuleCoverage(Settings settings){this.settings=Objects.requireNonNull(settings);reset();}
    void reset(){targets.clear();methods.clear();byId.clear();observed.clear();expected.clear();classified.clear();incomplete.clear();for(String rule:RULES)expected.put(rule,new TreeSet<>());}
    void classify(Tree node){classified.add(node);}
    void classify(Collection<? extends Tree> nodes){classified.addAll(nodes);}
    void declare(Tree node,String method,String symbol,String ordinal,String location,Collection<String> rules){
        classify(node);if(rules.isEmpty())return;
        if(targets.containsKey(node)){incomplete.addAll(rules);return;}
        List<Target> sites=new ArrayList<>();for(String rule:rules){Target target=new Target(node,rule,symbol,ordinal,location);
            if(!expected.get(rule).add(target.fact(RuleSiteFact.State.UNRESOLVED).id))incomplete.add(rule);
            byId.putIfAbsent(target.fact(RuleSiteFact.State.UNRESOLVED).id,target);sites.add(target);methods.computeIfAbsent(method,k->new ArrayList<>()).add(target);
        }targets.put(node,sites);
    }
    boolean declared(Tree site){return targets.containsKey(site);}
    private RuleSiteFact visit(Target target,boolean resolved){return target.fact(!settings.enabled(target.rule)?RuleSiteFact.State.DISABLED:resolved?RuleSiteFact.State.EVALUATED:RuleSiteFact.State.UNRESOLVED);}
    private void publish(SemanticEntry entry,RuleSiteFact site){entry.ruleSites.merge(site.id,site,RuleSiteFact::merge);observed.merge(site.id,site,RuleSiteFact::merge);}
    /** Record one actually evaluated call occurrence. A dynamically resolved
     * target absent from the declaration inventory invalidates the proof. */
    void evaluate(Tree node,SemanticEntry entry,Map<String,Boolean> evaluations){
        List<Target> sites=targets.getOrDefault(node,Collections.emptyList());Set<String> recorded=new HashSet<>();
        for(Target target:sites){recorded.add(target.rule);publish(entry,visit(target,Boolean.TRUE.equals(evaluations.get(target.rule))));}
        for(String rule:evaluations.keySet())if(!recorded.contains(rule))incomplete.add(rule);
    }
    /** 종료를 모두 확인한 진입 본문에서만 실제 실행에 이르지 않은 대상의 제외를 입증한다. */
    void finishEntry(SemanticEntry entry,boolean flowIncomplete,boolean exitsReconciled,Set<Tree> reached){
        if(flowIncomplete)for(String id:new ArrayList<>(entry.ruleSites.keySet())){Target target=byId.get(id);if(target!=null)publish(entry,visit(target,false));}
        for(String method:entry.methodCandidates)for(Target target:methods.getOrDefault(method,Collections.emptyList())){
            RuleSiteFact unresolved=visit(target,false);
            if(flowIncomplete||!entry.ruleSites.containsKey(unresolved.id)){
                boolean excluded=exitsReconciled&&method.equals(entry.entryMethodKey)&&!reached.contains(target.site);
                publish(entry,excluded?visit(target,true):unresolved);
            }
        }
    }
    Collection<RuleSiteFact> sites(){Map<String,RuleSiteFact> result=new TreeMap<>(observed);for(List<Target> sites:targets.values())for(Target target:sites){RuleSiteFact site=visit(target,false);result.putIfAbsent(site.id,site);}return Collections.unmodifiableCollection(result.values());}
    Map<String,RuleScopeProof> proofs(boolean inputComplete){Map<String,RuleScopeProof> result=new TreeMap<>();for(String rule:RULES)result.put(rule,new RuleScopeProof(rule,"SUPPORTED_REQUEST_ORIGIN_SINK_DECLARATIONS",expected.get(rule),inputComplete&&!incomplete.contains(rule)));return Collections.unmodifiableMap(result);}
    /** Independently audit skipped initializers, nested classes, method
     * references and unresolved receiver syntax. Unknown is not a zero target. */
    void audit(List<JavaDeclarationIndex.Type> types){
        Set<JavaDeclarationIndex.Unit> units=Collections.newSetFromMap(new IdentityHashMap<JavaDeclarationIndex.Unit,Boolean>());
        for(JavaDeclarationIndex.Type owner:types)if(units.add(owner.u)){
            Deque<Tree> pending=new ArrayDeque<>();pending.add(owner.u.tree);Set<Tree> seen=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
            while(!pending.isEmpty()){
                if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
                Tree node=pending.removeFirst();if(!seen.add(node)||node instanceof ImportTree)continue;
                if(!classified.contains(node)){
                    if(node instanceof MethodInvocationTree){ExpressionTree select=((MethodInvocationTree)node).getMethodSelect();String name=select instanceof MemberSelectTree?((MemberSelectTree)select).getIdentifier():select.toString();incomplete.addAll(SinkCatalog.possibleFlowRules(name));}
                    else if(node instanceof NewClassTree)incomplete.addAll(SinkCatalog.possibleConstructorRules(((NewClassTree)node).getIdentifier().toString()));
                    else if(node instanceof MemberReferenceTree)incomplete.addAll(RULES);
                }
                pending.addAll(node.children());
            }
        }
    }
}
