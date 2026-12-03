package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Run-owned, method-local structural control plan. Compiled from syntax before
 * value evaluation. Abrupt transfers are bound to actual lexical nodes, not names
 * or the current dynamic traversal stack. Only the compiler knows syntax shapes.
 * The executor can reuse these plans across call sites and entry points. */
final class MethodControlPlan {
    private final Map<TryTree,ControlFlowExecutor.TryRegion<StatementTree,CatchTree>> exceptionRegions=new IdentityHashMap<>();
    private final Map<SwitchTree,ControlFlowExecutor.SwitchRegion<StatementTree>> switches=new IdentityHashMap<>();
    private final Map<SwitchExpressionTree,ControlFlowExecutor.ValueSwitchRegion<StatementTree,ExpressionTree>> valueSwitches=new IdentityHashMap<>();
    private final Map<StatementTree,LoopPlan> loops=new IdentityHashMap<>();
    private final Map<StatementTree,StatementTree> jumps=new IdentityHashMap<>();
    private final Map<StatementTree,ControlFlowExecutor.Edges<StatementTree>> edges=new IdentityHashMap<>();
    private final Map<StatementTree,StatementFlow.Plan> leaves=new IdentityHashMap<>();
    private final Map<List<? extends StatementTree>,ScopePlan> sequences=new HashMap<>();
    private final Set<String> patternNames=new LinkedHashSet<>();
    private Set<String> frozenPatterns;
    static final class ScopePlan {
        final ControlFlowExecutor.Plan<StatementTree> graph;
        final Set<String> declarations,patterns;
        ScopePlan(ControlFlowExecutor.Plan<StatementTree> graph,Set<String> declarations,Set<String> patterns){
            this.graph=graph;this.declarations=Collections.unmodifiableSet(declarations);this.patterns=patterns;
        }
    }
    private final Deque<Tree> regions=new ArrayDeque<>();
    boolean enter(Tree node){
        if(node instanceof TypePatternTree){patternNames.add(((TypePatternTree)node).getName());frozenPatterns=null;}
        if(node instanceof StatementTree){
            StatementTree s=(StatementTree)node;
            LoopPlan loop=LoopPlan.of(s);if(loop!=null)loops.put(s,loop);
            if(s instanceof BreakTree||s instanceof ContinueTree)bindJump(s);
            if(s instanceof SwitchTree)switches.put((SwitchTree)s,compileSwitch((SwitchTree)s));
            if(s instanceof TryTree)exceptionRegions.put((TryTree)s,compileTry((TryTree)s));
        }
        if(node instanceof SwitchExpressionTree)valueSwitches.put((SwitchExpressionTree)node,compileValueSwitch((SwitchExpressionTree)node));
        boolean region=node instanceof LabeledStatementTree||node instanceof SwitchTree||node instanceof SwitchExpressionTree||node instanceof StatementTree&&loops.containsKey(node);
        if(region)regions.push(node);
        return region;
    }
    void exit(Tree node,boolean region){if(region&&regions.pop()!=node)throw new IllegalStateException("control scope");}
    private void bindJump(StatementTree jump){
        boolean breaking=jump instanceof BreakTree;
        String label=breaking?((BreakTree)jump).getLabel():((ContinueTree)jump).getLabel();
        for(Tree region:regions){
            // Java forbids break or continue across a switch-expression boundary.
            if(region instanceof SwitchExpressionTree)return;
            StatementTree target=(StatementTree)region;
            if(label==null){if(loops.containsKey(target)||breaking&&target instanceof SwitchTree){jumps.put(jump,target);return;}}
            else if(target instanceof LabeledStatementTree&&label.equals(((LabeledStatementTree)target).getLabel())){
                StatementTree body=((LabeledStatementTree)target).getStatement();
                if(breaking)jumps.put(jump,target);
                else if(loops.containsKey(body))jumps.put(jump,body);
                return;
            }
        }
    }
    StatementTree jumpTarget(StatementTree jump){return jumps.get(jump);}
    StatementFlow.Plan leaf(StatementTree stmt){return leaves.computeIfAbsent(stmt,s->StatementFlow.Plan.compile(s,jumps.get(s)));}
    LoopPlan loop(StatementTree statement){return loops.get(statement);}
    ControlFlowExecutor.TryRegion<StatementTree,CatchTree> exceptionRegion(TryTree statement){return exceptionRegions.get(statement);}
    ControlFlowExecutor.SwitchRegion<StatementTree> switchRegion(SwitchTree statement){return switches.get(statement);}
    private static ControlFlowExecutor.SwitchRegion<StatementTree> compileSwitch(SwitchTree tree){
        List<? extends CaseTree> cases=tree.getCases();
        if(cases.isEmpty()||cases.size()>64)return null;
        boolean rules=cases.get(0).getStatements()==null,declarations=false,fallThrough=false;
        List<ControlFlowExecutor.Region<StatementTree>> groups=new ArrayList<>();
        List<Boolean> stops=new ArrayList<>();
        for(CaseTree item:cases){
            List<? extends StatementTree> statements=item.getStatements();
            if((statements==null)!=rules)return null;
            if(rules){
                Tree body=item.getBody();if(!(body instanceof StatementTree))return null;
                groups.add(region((StatementTree)body));stops.add(true);continue;
            }
            if(statements.stream().anyMatch(s->s instanceof VariableTree))declarations=true;
            StatementTree last=statements.isEmpty()?null:statements.get(statements.size()-1);
            boolean stopsHere=last instanceof BreakTree||last instanceof ReturnTree||last instanceof ThrowTree;
            if(last!=null&&!stopsHere)fallThrough=true;
            groups.add(new ControlFlowExecutor.Region<>(statements));stops.add(stopsHere);
        }
        // Cross-label local initialization still needs a definite-assignment domain.
        if(!rules&&declarations&&fallThrough)return null;
        return new ControlFlowExecutor.SwitchRegion<>(rules,groups,stops);
    }
    ControlFlowExecutor.ValueSwitchRegion<StatementTree,ExpressionTree> valueSwitchRegion(SwitchExpressionTree tree){return valueSwitches.get(tree);}
    private static ControlFlowExecutor.ValueSwitchRegion<StatementTree,ExpressionTree> compileValueSwitch(SwitchExpressionTree tree){
        List<? extends CaseTree> cases=tree.getCases();if(cases.isEmpty()||cases.size()>64)return null;
        boolean rules=cases.get(0).getStatements()==null,declarations=false,fallThrough=false;
        List<ControlFlowExecutor.Region<StatementTree>> groups=new ArrayList<>();
        List<Boolean> stops=new ArrayList<>();List<ExpressionTree> expressions=new ArrayList<>();
        for(CaseTree item:cases){
            List<? extends StatementTree> statements=item.getStatements();if((statements==null)!=rules)return null;
            if(rules){Tree body=item.getBody();
                if(body instanceof ExpressionTree){expressions.add((ExpressionTree)body);groups.add(new ControlFlowExecutor.Region<>(Collections.emptyList()));}
                else if(body instanceof BlockTree||body instanceof ThrowTree){expressions.add(null);groups.add(region((StatementTree)body));}
                else return null;
                stops.add(true);continue;
            }
            if(statements.stream().anyMatch(s->s instanceof VariableTree))declarations=true;
            StatementTree last=statements.isEmpty()?null:statements.get(statements.size()-1);
            boolean stop=last instanceof YieldTree||last instanceof ThrowTree;
            if(last!=null&&!stop)fallThrough=true;
            groups.add(new ControlFlowExecutor.Region<>(statements));stops.add(stop);expressions.add(null);
        }
        // Do not invent a definite-assignment proof across colon labels.
        if(!rules&&declarations&&fallThrough)return null;
        return new ControlFlowExecutor.ValueSwitchRegion<>(new ControlFlowExecutor.SwitchRegion<>(rules,groups,stops),expressions);
    }
    private static ControlFlowExecutor.TryRegion<StatementTree,CatchTree> compileTry(TryTree tree){
        List<ControlFlowExecutor.Handler<StatementTree,CatchTree>> handlers=new ArrayList<>();
        for(CatchTree item:tree.getCatches())handlers.add(new ControlFlowExecutor.Handler<>(item,region(item.getBlock())));
        List<StatementTree> resources=new ArrayList<>();
        for(Tree item:tree.getResources()){
            if(!(item instanceof VariableTree||item instanceof ExpressionStatementTree))return null;
            resources.add((StatementTree)item);
        }
        return new ControlFlowExecutor.TryRegion<>(region(tree.getBlock()),handlers,region(tree.getFinallyBlock()),handlers.size()<=32&&resources.size()<=32,resources);
    }
    ControlFlowExecutor.Plan<StatementTree> sequence(List<? extends StatementTree> statements){return scopePlan(statements).graph;}
    ScopePlan scopePlan(List<? extends StatementTree> statements){
        ScopePlan cached=sequences.get(statements);
        if(cached!=null)return cached;
        Set<String> declarations=new LinkedHashSet<>();
        for(StatementTree item:statements)if(item instanceof VariableTree)declarations.add(((VariableTree)item).getName());
        // Collected during the original method traversal, not per path.
        if(frozenPatterns==null)frozenPatterns=Collections.unmodifiableSet(new LinkedHashSet<>(patternNames));
        ScopePlan plan=new ScopePlan(new ControlFlowExecutor.Plan<>(statements,s->edges.computeIfAbsent(s,this::compile)),declarations,frozenPatterns);
        if(sequences.size()<512)sequences.put(Collections.unmodifiableList(new ArrayList<>(statements)),plan);
        return plan;
    }
    private static ControlFlowExecutor.Region<StatementTree> region(StatementTree stmt){
        if(stmt==null)return null;
        return new ControlFlowExecutor.Region<>(stmt instanceof BlockTree?((BlockTree)stmt).getStatements():Collections.singletonList(stmt));
    }
    private ControlFlowExecutor.Edges<StatementTree> compile(StatementTree stmt){
        if(stmt instanceof LabeledStatementTree)return ControlFlowExecutor.Edges.label(region(((LabeledStatementTree)stmt).getStatement()));
        if(stmt instanceof IfTree){IfTree b=(IfTree)stmt;return ControlFlowExecutor.Edges.branch(region(b.getThenStatement()),region(b.getElseStatement()));}
        if(stmt instanceof BlockTree)return ControlFlowExecutor.Edges.scope(region(stmt));
        if(loops.containsKey(stmt))return ControlFlowExecutor.Edges.structured(ControlFlowExecutor.Kind.LOOP);
        if(stmt instanceof SwitchTree)return ControlFlowExecutor.Edges.structured(ControlFlowExecutor.Kind.SWITCH);
        if(stmt instanceof TryTree)return ControlFlowExecutor.Edges.structured(ControlFlowExecutor.Kind.TRY);
        if(stmt instanceof SynchronizedTree)return ControlFlowExecutor.Edges.structured(ControlFlowExecutor.Kind.MONITOR);
        if(stmt instanceof AssertTree)return ControlFlowExecutor.Edges.structured(ControlFlowExecutor.Kind.ASSERT);
        return ControlFlowExecutor.Edges.transfer();
    }
}
