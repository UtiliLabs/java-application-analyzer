package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.SourceFile;
import java.util.*;
import java.util.concurrent.CancellationException;

/** One immutable source hierarchy per analysis run. Exact non-generic edges
 * serve declaration resolution; possible edges retain ambiguous/raw generic
 * subtype candidates for conservative dispatch. Neither implies a runtime classpath. */
final class TypeHierarchy {
    static final class Parents {
        final List<Type> exact;
        final boolean unresolved;
        Parents(List<Type> exact,boolean unresolved){this.exact=Collections.unmodifiableList(new ArrayList<>(exact));this.unresolved=unresolved;}
    }
    static final class Descendants {
        final List<Type> types;
        final boolean bounded;
        Descendants(List<Type> types,boolean bounded){this.types=Collections.unmodifiableList(new ArrayList<>(types));this.bounded=bounded;}
    }
    private final Map<Type,Parents> parents=new IdentityHashMap<>();
    private final Map<Type,List<Type>> possibleChildren=new IdentityHashMap<>();
    private final Map<Type,Descendants> descendants=new LinkedHashMap<>(64,0.75f,true);
    private final Settings settings;
    private final JavaDeclarationIndex index;
    TypeHierarchy(JavaDeclarationIndex index,Settings settings){
        this.settings=Objects.requireNonNull(settings);this.index=Objects.requireNonNull(index);
        for(Type child:index.types()){
            if(Thread.currentThread().isInterrupted())throw new CancellationException();
            List<Type> exact=new ArrayList<>();boolean unresolved=false;
            List<Tree> refs=new ArrayList<>();if(child.c.getExtendsClause()!=null)refs.add(child.c.getExtendsClause());refs.addAll(child.c.getImplementsClause());
            for(Tree ref:refs){
                boolean generic=ref instanceof ParameterizedTypeTree;
                Tree raw=generic?((ParameterizedTypeTree)ref).getType():ref;
                if(!(raw instanceof IdentifierTree||raw instanceof MemberSelectTree)){unresolved=true;continue;}
                String name=child.u.resolve(raw.toString());List<Type> candidates=index.lookup(child.u,name);
                if(candidates.isEmpty()&&(name.equals("Object")||name.equals("java.lang.Object"))&&!generic)continue;
                for(Type candidate:candidates)possibleChildren.computeIfAbsent(candidate,k->new ArrayList<>()).add(child);
                if(candidates.size()==1)exact.add(candidates.get(0));else unresolved=true;
            }
            parents.put(child,new Parents(exact,unresolved));
        }
        for(Map.Entry<Type,List<Type>> entry:possibleChildren.entrySet())entry.setValue(Collections.unmodifiableList(entry.getValue()));
    }
    Parents parents(Type child){Parents result=parents.get(child);if(result==null)throw new IllegalArgumentException("unknown hierarchy type");return result;}
    List<Type> direct(Type child){return parents(child).exact;}
    /** Preserve precise interface-contract traversal. Unknown external edges do not
     * manufacture a contract. Known cycles or limits invalidate this candidate census. */
    boolean contracts(Type type,Set<Type> result){return contracts(type,result,Collections.newSetFromMap(new IdentityHashMap<Type,Boolean>()),Collections.newSetFromMap(new IdentityHashMap<Type,Boolean>()),0,new int[]{0});}
    private boolean contracts(Type type,Set<Type> result,Set<Type> active,Set<Type> done,int depth,int[] steps){
        if(Thread.currentThread().isInterrupted())throw new CancellationException();
        if(active.contains(type)||depth>settings.maxCallDepth||++steps[0]>settings.maxPathsPerEntry)return false;
        if(!done.add(type))return true;active.add(type);
        try{for(Type parent:direct(type)){if(!parent.c.getTypeParameters().isEmpty())continue;if(parent.c.getKind()==Tree.Kind.INTERFACE)result.add(parent);if(!contracts(parent,result,active,done,depth+1,steps))return false;}return true;}
        finally{active.remove(type);}
    }
    /** A complete explicit sealed hierarchy is a finite runtime type domain.
     * Missing permits, non-sealed branches, generic edges, malformed or duplicate
     * declarations and budget exhaustion never certify closure. Implicit permits
     * remain unresolved until their compilation-unit census is independently proven. */
    List<Type> closedConcreteTypes(Unit caller,Type root){
        if(!root.c.getModifiers().getFlags().contains(Modifier.SEALED))return null;
        Set<Type> active=Collections.newSetFromMap(new IdentityHashMap<Type,Boolean>());
        Set<Type> done=Collections.newSetFromMap(new IdentityHashMap<Type,Boolean>());
        List<Type> concrete=new ArrayList<>();
        return closed(caller,root,active,done,concrete,0,new int[]{0})?Collections.unmodifiableList(concrete):null;
    }
    private boolean closed(Unit caller,Type node,Set<Type> active,Set<Type> done,List<Type> concrete,int depth,int[] steps){
        if(Thread.currentThread().isInterrupted())throw new CancellationException();
        if(depth>settings.maxCallDepth||++steps[0]>settings.maxPathsPerEntry||active.contains(node))return false;
        if(done.contains(node))return true;
        if(!node.c.getTypeParameters().isEmpty()||parents(node).unresolved||node.c.getExtendsClause() instanceof ParameterizedTypeTree||node.c.getImplementsClause().stream().anyMatch(x->x instanceof ParameterizedTypeTree))return false;
        Set<Modifier> flags=node.c.getModifiers().getFlags();
        if(flags.contains(Modifier.NON_SEALED))return false;
        boolean leaf=flags.contains(Modifier.FINAL)||node.c.getKind()==Tree.Kind.RECORD;
        boolean sealed=flags.contains(Modifier.SEALED);
        if(leaf==sealed||node.c.getKind()!=Tree.Kind.CLASS&&node.c.getKind()!=Tree.Kind.INTERFACE&&node.c.getKind()!=Tree.Kind.RECORD)return false;
        List<Type> children=new ArrayList<>();
        for(Type child:possibleChildren.getOrDefault(node,Collections.emptyList()))if(inScope(caller,child))children.add(child);
        if(leaf){if(!children.isEmpty()||flags.contains(Modifier.ABSTRACT)||node.c.getKind()==Tree.Kind.INTERFACE)return false;}
        else{
            List<Tree> permits=node.c.getPermitsClause();
            if(permits.isEmpty()||permits.size()!=children.size())return false;
            Set<Type> named=Collections.newSetFromMap(new IdentityHashMap<Type,Boolean>());
            for(Tree ref:permits){
                if(++steps[0]>settings.maxPathsPerEntry||!(ref instanceof IdentifierTree||ref instanceof MemberSelectTree))return false;
                List<Type> candidates=index.lookup(node.u,node.u.resolve(ref.toString()));
                if(candidates.size()!=1)return false;
                Type child=candidates.get(0);
                if(!named.add(child)||!children.contains(child)||!direct(child).contains(node))return false;
            }
            active.add(node);
            try{for(Type child:children)if(!closed(caller,child,active,done,concrete,depth+1,steps))return false;}
            finally{active.remove(node);}
        }
        if(node.c.getKind()!=Tree.Kind.INTERFACE&&!flags.contains(Modifier.ABSTRACT))concrete.add(node);
        done.add(node);return true;
    }

    /** Bounded inverse traversal; a truncated traversal cannot certify a single dispatch. */
    Descendants descendants(Unit caller,Type type){
        boolean cache=caller.file.scope==SourceFile.Scope.MAIN;
        Descendants prior=cache?descendants.get(type):null;if(prior!=null)return prior;
        List<Type> result=new ArrayList<>();Set<Type> seen=Collections.newSetFromMap(new IdentityHashMap<Type,Boolean>());seen.add(type);
        Deque<Type> queue=new ArrayDeque<>();Deque<Integer> depths=new ArrayDeque<>();queue.add(type);depths.add(0);boolean bounded=true;
        while(!queue.isEmpty()){
            if(Thread.currentThread().isInterrupted())throw new CancellationException();
            Type node=queue.removeFirst();int depth=depths.removeFirst();
            for(Type child:possibleChildren.getOrDefault(node,Collections.emptyList())){
                if(!inScope(caller,child))continue;
                if(child==type){bounded=false;continue;}
                if(seen.contains(child))continue;
                if(depth>=settings.maxCallDepth||result.size()>=settings.maxPathsPerEntry){bounded=false;break;}
                seen.add(child);result.add(child);queue.add(child);depths.add(depth+1);
            }
            if(!bounded)break;
        }
        Descendants answer=new Descendants(result,bounded);
        if(cache){
            if(descendants.size()>=128){Iterator<Type> old=descendants.keySet().iterator();old.next();old.remove();}
            descendants.put(type,answer);
        }
        return answer;
    }
    private static boolean inScope(Unit caller,Type child){
        return caller.file.scope.canSee(child.u.file.scope,caller.module.equals(child.u.module));
    }
}
