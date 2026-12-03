package io.javaapplicationanalyzer.analysis;

import java.util.*;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.StatementTree;
import java.util.concurrent.CancellationException;
import java.util.function.*;

/**
 * Run-owned structured control-flow graph interpreter. A basic block has a
 * normal continuation and, for a branch, distinct true/false region edges.
 * Abruptly terminated paths bypass normal successors. Region transfers handle
 * language semantics; the scheduler owns routing, order and shared budgets.
 */
final class ControlFlowExecutor<S,P> {
    enum Kind { TRANSFER, BRANCH, SCOPE, LOOP, SWITCH, TRY, MONITOR, ASSERT, LABEL }
    static final class Region<S> {
        final List<S> statements;
        Region(List<? extends S> statements){this.statements=Collections.unmodifiableList(new ArrayList<>(statements));}
    }
    static final class Edges<S> {
        final Kind kind;
        final Region<S> whenTrue,whenFalse;
        private Edges(Kind kind,Region<S> whenTrue,Region<S> whenFalse){
            this.kind=kind;this.whenTrue=whenTrue;this.whenFalse=whenFalse;
        }
        static <S> Edges<S> transfer(){return new Edges<>(Kind.TRANSFER,null,null);}
        static <S> Edges<S> branch(Region<S> whenTrue,Region<S> whenFalse){return new Edges<>(Kind.BRANCH,whenTrue,whenFalse);}
        static <S> Edges<S> scope(Region<S> region){return new Edges<>(Kind.SCOPE,Objects.requireNonNull(region),null);}
        static <S> Edges<S> label(Region<S> region){return new Edges<>(Kind.LABEL,Objects.requireNonNull(region),null);}
        static <S> Edges<S> structured(Kind kind){
            if(kind!=Kind.LOOP&&kind!=Kind.SWITCH&&kind!=Kind.TRY&&kind!=Kind.MONITOR&&kind!=Kind.ASSERT)throw new IllegalArgumentException("region kind");
            return new Edges<>(kind,null,null);
        }
    }
    static final class Block<S> {
        final S operation;
        final int successor;
        final Edges<S> edges;
        Block(S operation,int successor,Edges<S> edges){this.operation=operation;this.successor=successor;this.edges=edges;}
    }
    static final class Plan<S> {
        final List<Block<S>> blocks;
        Plan(List<? extends S> statements){this(statements,ignored->Edges.transfer());}
        Plan(List<? extends S> statements,Function<S,Edges<S>> compiler){
            List<Block<S>> result=new ArrayList<>(statements.size());
            for(int i=0;i<statements.size();i++){
                S op=statements.get(i);
                result.add(new Block<>(op,i+1,Objects.requireNonNull(compiler.apply(op))));
            }
            blocks=Collections.unmodifiableList(result);
        }
    }
    static final class Choice<P> {
        final P path;final boolean truth;
        Choice(P path,boolean truth){this.path=path;this.truth=truth;}
    }
    interface Transfer<S,P> { List<P> apply(S operation,P path); }
    interface GraphTransfer<S,P> extends Transfer<S,P> {
        void prepare(S operation,P path);
        List<Choice<P>> choose(S operation,P path);
        List<P> scope(Region<S> region,P path);
        void finishBranch(S operation,P input,List<P> exits);
        default void finishLabel(S operation,List<P> exits){throw new IllegalStateException("missing label transfer");}
        List<P> structured(Kind kind,S operation,P path);
        /** A missing structured region is not a leaf operation. */
        default List<P> unsupported(S operation,P path){throw new IllegalStateException("unsupported control region");}
    }
    List<P> execute(Plan<S> plan,List<P> initial,Predicate<P> terminal,Predicate<P> allow,
                    Transfer<S,P> transfer){
        return executeGraph(plan,initial,terminal,allow,new GraphTransfer<S,P>(){
            public void prepare(S operation,P path){}
            public List<P> apply(S operation,P path){return transfer.apply(operation,path);}
            public List<Choice<P>> choose(S operation,P path){throw new IllegalStateException("missing branch transfer");}
            public List<P> scope(Region<S> region,P path){throw new IllegalStateException("missing scope transfer");}
            public void finishBranch(S operation,P input,List<P> exits){}
            public List<P> structured(Kind kind,S operation,P path){throw new IllegalStateException("missing region transfer");}
        });
    }
    List<P> executeGraph(Plan<S> plan,List<P> initial,Predicate<P> terminal,Predicate<P> allow,
                         GraphTransfer<S,P> transfer){
        List<P> frontier=new ArrayList<>(initial);
        int pc=0;
        while(pc<plan.blocks.size()){
            if(Thread.currentThread().isInterrupted())throw new CancellationException();
            Block<S> block=plan.blocks.get(pc);
            List<P> next=new ArrayList<>();
            for(P path:frontier){
                if(terminal.test(path)||!allow.test(path)){next.add(path);continue;}
                transfer.prepare(block.operation,path);
                if(terminal.test(path)){next.add(path);continue;}
                Edges<S> edge=block.edges;
                switch(edge.kind){
                    case BRANCH:
                        List<P> exits=new ArrayList<>();
                        for(Choice<P> choice:transfer.choose(block.operation,path)){
                            if(terminal.test(choice.path)){exits.add(choice.path);continue;}
                            Region<S> target=choice.truth?edge.whenTrue:edge.whenFalse;
                            if(target==null)exits.add(choice.path);
                            else exits.addAll(transfer.scope(target,choice.path));
                        }
                        transfer.finishBranch(block.operation,path,exits);
                        next.addAll(exits);break;
                    case SCOPE:
                        next.addAll(transfer.scope(edge.whenTrue,path));break;
                    case LABEL:
                        List<P> labelExits=transfer.scope(edge.whenTrue,path);
                        transfer.finishLabel(block.operation,labelExits);
                        next.addAll(labelExits);break;
                    case LOOP:case SWITCH:case TRY:case MONITOR:case ASSERT:
                        List<P> region=transfer.structured(edge.kind,block.operation,path);
                        next.addAll(region==null?transfer.unsupported(block.operation,path):region);break;
                    default:
                        next.addAll(transfer.apply(block.operation,path));
                }
            }
            frontier=next;pc=block.successor;
        }
        return frontier;
    }

    /** A compiled statement switch: entry edges, rule regions and colon
     * fall-through groups. The domain supplies selector choices, not routing. */
    static final class SwitchRegion<S> {
        final boolean rules;
        final List<Region<S>> groups;
        final List<Boolean> stops;
        SwitchRegion(boolean rules,List<Region<S>> groups,List<Boolean> stops){
            if(groups.size()!=stops.size())throw new IllegalArgumentException("switch group count");
            this.rules=rules;this.groups=Collections.unmodifiableList(new ArrayList<>(groups));
            this.stops=Collections.unmodifiableList(new ArrayList<>(stops));
        }
        Region<S> entry(int index){
            if(rules)return groups.get(index);
            List<S> statements=new ArrayList<>();
            for(int j=index;j<groups.size();j++){
                statements.addAll(groups.get(j).statements);if(stops.get(j))break;
            }
            return new Region<>(statements);
        }
    }
    static final class CaseChoice<P> {
        final int index;final P path;
        CaseChoice(int index,P path){this.index=index;this.path=path;}
    }
    interface SwitchTransfer<S,P,V> {
        FlowCompletion<V> completion(P path);
        void completion(P path,FlowCompletion<V> completion);
        List<P> scope(Region<S> region,P path);
        void leave(P input,P exit);
    }
    <V> List<P> executeSwitch(StatementTree target,SwitchRegion<S> region,P input,
                          List<CaseChoice<P>> choices,SwitchTransfer<S,P,V> transfer){
        if(region==null||choices==null)return null;
        List<P> exits=new ArrayList<>();
        for(CaseChoice<P> choice:choices){
            if(Thread.currentThread().isInterrupted())throw new CancellationException();
            if(choice.index<0||transfer.completion(choice.path).terminal()){exits.add(choice.path);continue;}
            for(P exit:transfer.scope(region.entry(choice.index),choice.path)){
                if(transfer.completion(exit).reaches(FlowCompletion.Kind.BREAK,target))transfer.completion(exit,FlowCompletion.normal());
                transfer.leave(input,exit);exits.add(exit);
            }
        }
        return exits;
    }

    /** Expression switch uses the same region routing as statement switch.
     * A value expression is a leaf; a statement region must yield or complete abruptly. */
    static final class ValueSwitchRegion<S,E> {
        final SwitchRegion<S> statements;
        final List<E> expressions;
        ValueSwitchRegion(SwitchRegion<S> statements,List<E> expressions){
            this.statements=Objects.requireNonNull(statements);
            if(statements.groups.size()!=expressions.size())throw new IllegalArgumentException("value switch group count");
            this.expressions=Collections.unmodifiableList(new ArrayList<>(expressions));
        }
    }
    interface ValueSwitchTransfer<S,E,P,V> {
        FlowCompletion<V> completion(P path);
        void completion(P path,FlowCompletion<V> completion);
        List<ExpressionFlow.BranchValue<P,V>> value(E expression,P path);
        List<P> scope(Region<S> region,P path);
        V yielded(P path);
        void unresolved(P path,int index);
        void leave(P input,P exit);
    }
    <E,V> List<ExpressionFlow.BranchValue<P,V>> executeValueSwitch(ValueSwitchRegion<S,E> region,P input,
            List<CaseChoice<P>> choices,ValueSwitchTransfer<S,E,P,V> transfer){
        if(region==null||choices==null)return null;
        List<ExpressionFlow.BranchValue<P,V>> out=new ArrayList<>();
        for(CaseChoice<P> choice:choices){
            if(Thread.currentThread().isInterrupted())throw new CancellationException();
            P path=choice.path;
            if(transfer.completion(path).terminal()||choice.index<0){
                if(!transfer.completion(path).terminal())transfer.unresolved(path,choice.index);
                out.add(new ExpressionFlow.BranchValue<>(path,null));continue;
            }
            E expression=region.expressions.get(choice.index);
            if(expression!=null){
                for(ExpressionFlow.BranchValue<P,V> value:transfer.value(expression,path)){
                    transfer.leave(input,value.path);out.add(value);
                }
            }else for(P exit:transfer.scope(region.statements.entry(choice.index),path)){
                V value=null;ValueFacts facts=ValueFacts.UNKNOWN;
                FlowCompletion<V> completion=transfer.completion(exit);
                if(completion.kind==FlowCompletion.Kind.YIELD){value=transfer.yielded(exit);facts=completion.facts;transfer.completion(exit,FlowCompletion.normal());}
                else if(!completion.terminal())transfer.unresolved(exit,choice.index);
                transfer.leave(input,exit);out.add(new ExpressionFlow.BranchValue<>(exit,value,facts));
            }
        }
        return out;
    }

    /** A compiled exception region. Handler order is the source order, and
     * cleanup is a separate edge from every resolved completion. */
    static final class Handler<S,H> {
        final H key; final Region<S> body;
        Handler(H key,Region<S> body){this.key=Objects.requireNonNull(key);this.body=Objects.requireNonNull(body);}
    }
    static final class TryRegion<S,H> {
        final Region<S> body,cleanup;final List<Handler<S,H>> handlers;final List<S> resources;final boolean supported;
        TryRegion(Region<S> body,List<Handler<S,H>> handlers,Region<S> cleanup,boolean supported){
            this(body,handlers,cleanup,supported,Collections.emptyList());
        }
        TryRegion(Region<S> body,List<Handler<S,H>> handlers,Region<S> cleanup,boolean supported,List<S> resources){
            this.resources=Collections.unmodifiableList(new ArrayList<>(resources));
            this.body=Objects.requireNonNull(body);this.handlers=Collections.unmodifiableList(new ArrayList<>(handlers));this.cleanup=cleanup;this.supported=supported;
        }
    }
    interface ExceptionTransfer<S,H,P,V> extends ResourceFlow.Transfer<S,P,V> {
        FlowCompletion<V> completion(P path);
        void completion(P path,FlowCompletion<V> completion);
        List<P> scope(Region<S> region,P path);
        Boolean matches(H handler,FlowCompletion<V> thrown);
        P possibleHandler(P path);
        List<P> handle(Handler<S,H> handler,P path);
        P cleanup(P path);
        void resumed(P path,FlowCompletion<V> suspended,Region<S> cleanup);
        default List<ResourceFlow.Acquisition<P,V>> acquire(S resource,P path){throw new IllegalStateException("missing resource transfer");}
        default List<P> close(EvaluatedValue<V> resource,P path){throw new IllegalStateException("missing resource close transfer");}
        default void leaveResources(P path){}
    }
    /** Route first-match exception edges and suspend/resume on cleanup. An
     * unknown match cannot be skipped in favor of a later known handler. */
    <H,V> List<P> executeTry(TryRegion<S,H> region,P input,ExceptionTransfer<S,H,P,V> transfer){
        if(region==null||!region.supported)return null;
        List<P> handled=new ArrayList<>();
        List<P> completed=region.resources.isEmpty()?transfer.scope(region.body,input):
                ResourceFlow.execute(region.resources,input,p->transfer.scope(region.body,p),transfer);
        for(P pending:completed){
            FlowCompletion<V> completion=transfer.completion(pending);
            if(completion.kind!=FlowCompletion.Kind.THROW){handled.add(pending);continue;}
            boolean consumed=false;
            for(Handler<S,H> handler:region.handlers){
                Boolean match=transfer.matches(handler.key,completion);
                if(match==null){
                    P possible=transfer.possibleHandler(pending);
                    if(possible==null){handled.add(pending);consumed=true;break;}
                    handled.addAll(transfer.handle(handler,possible));
                    continue;
                }
                if(match){handled.addAll(transfer.handle(handler,pending));consumed=true;break;}
            }
            if(!consumed)handled.add(pending);
        }
        if(region.cleanup==null)return handled;
        List<P> exits=new ArrayList<>();
        for(P pending:handled){
            FlowCompletion<V> suspended=transfer.completion(pending);
            if(suspended.kind==FlowCompletion.Kind.ABORTED){exits.add(pending);continue;}
            P cleanup=transfer.cleanup(pending);transfer.completion(cleanup,FlowCompletion.normal());
            for(P exit:transfer.scope(region.cleanup,cleanup)){
                FlowCompletion<V> resumed=FlowCompletion.resume(suspended,transfer.completion(exit));
                transfer.completion(exit,resumed);
                if(resumed==suspended)transfer.resumed(exit,suspended,region.cleanup);
                exits.add(exit);
            }
        }
        return exits;
    }

    /** Loop routing is shared by all abstract domains. The domain computes
     * facts and transfers; the executor owns entry/back/exit edges, targeted
     * abrupt completion, exact unrolling and bounded fixed-point scheduling. */
    interface LoopTransfer<P,V> {
        FlowCompletion<V> completion(P path);
        void completion(P path,FlowCompletion<V> completion);
        boolean feasible(P path);
        boolean allowHead(P path);
        void limit(P path);
        boolean equivalent(P left,P right);
        P snapshot(P path);
        boolean unresolvedCycle(P path);
        void cycle(P path);
        P first(P path);
        P exact(P path,int iteration);
        List<Choice<P>> choose(P path);
        boolean prepareBody(P path);
        List<P> body(P path);
        List<P> update(P path,boolean exact);
    }
    private <V> List<P> loopBack(StatementTree target,List<P> bodies,List<P> exits,LoopTransfer<P,V> transfer,boolean exact){
        List<P> back=new ArrayList<>();
        for(P path:bodies){
            FlowCompletion<V> completion=transfer.completion(path);
            if(completion.reaches(FlowCompletion.Kind.BREAK,target)){
                transfer.completion(path,FlowCompletion.normal());exits.add(path);continue;
            }
            if(completion.reaches(FlowCompletion.Kind.CONTINUE,target))transfer.completion(path,FlowCompletion.normal());
            if(transfer.completion(path).terminal()){exits.add(path);continue;}
            for(P updated:transfer.update(path,exact)){
                if(transfer.completion(updated).terminal())exits.add(updated);else back.add(updated);
            }
        }
        return back;
    }
    <V> List<P> executeLoop(StatementTree target,P entry,boolean firstBody,int exactCount,int stateLimit,LoopTransfer<P,V> transfer){
        List<P> exits=new ArrayList<>();
        if(transfer.completion(entry).terminal())return Collections.singletonList(entry);
        if(exactCount>=0){
            List<P> heads=Collections.singletonList(entry);
            for(int i=0;i<exactCount&&!heads.isEmpty();i++){
                List<P> next=new ArrayList<>();
                for(P head:heads){
                    if(Thread.currentThread().isInterrupted())throw new CancellationException();
                    if(!transfer.feasible(head))continue;
                    if(!transfer.allowHead(head)){transfer.limit(head);exits.add(head);continue;}
                    P body=transfer.exact(head,i);
                    if(transfer.prepareBody(body))next.addAll(loopBack(target,transfer.body(body),exits,transfer,true));
                }
                heads=next;
            }
            exits.addAll(heads);return exits;
        }
        FixedPoint<P> work=new FixedPoint<>(stateLimit,transfer::equivalent,transfer::snapshot);
        if(firstBody){P body=transfer.first(entry);if(transfer.prepareBody(body))work.offerAll(loopBack(target,transfer.body(body),exits,transfer,false));}
        else work.offer(entry);
        while(work.pending()){
            P head=work.take();if(transfer.completion(head).terminal()){exits.add(head);continue;}
            if(!transfer.feasible(head))continue;
            if(!transfer.allowHead(head)){transfer.limit(head);exits.add(head);continue;}
            // An already-seen head needs no new state slot. Test convergence before capacity.
            if(work.contains(head)){
                if(transfer.unresolvedCycle(head)){transfer.cycle(head);exits.add(head);}
                continue;
            }
            if(work.full()){transfer.limit(head);exits.add(head);continue;}
            work.remember(head);
            // A condition with side effects is transferred exactly once per head.
            for(Choice<P> choice:transfer.choose(head)){
                if(transfer.completion(choice.path).terminal()||!choice.truth){exits.add(choice.path);continue;}
                if(transfer.feasible(choice.path)&&transfer.prepareBody(choice.path))work.offerAll(loopBack(target,transfer.body(choice.path),exits,transfer,false));
            }
        }
        return exits;
    }

    /** One bounded fixed-point frontier, used for back edges of loop regions.
     * Snapshots are isolated by the caller's domain copy operation. */
    static final class FixedPoint<P> {
        private final Deque<P> work=new ArrayDeque<>();
        private final List<P> seen=new ArrayList<>();
        private final int limit;
        private final BiPredicate<P,P> equivalent;
        private final Function<P,P> snapshot;
        FixedPoint(int limit,BiPredicate<P,P> equivalent,Function<P,P> snapshot){
            if(limit<1)throw new IllegalArgumentException("state limit");
            this.limit=limit;this.equivalent=equivalent;this.snapshot=snapshot;
        }
        void offer(P path){work.addLast(path);}
        void offerAll(Collection<P> paths){work.addAll(paths);}
        boolean pending(){return !work.isEmpty();}
        P take(){if(Thread.currentThread().isInterrupted())throw new CancellationException();return work.removeFirst();}
        boolean full(){return seen.size()>=limit;}
        boolean contains(P path){for(P prior:seen)if(equivalent.test(prior,path))return true;return false;}
        void remember(P path){if(full())throw new IllegalStateException("state limit");seen.add(snapshot.apply(path));}
    }
}
