package io.javaapplicationanalyzer.analysis;

import java.util.*;

/** 실행 중 불변인 모듈 소속 및 직접 의존 관계. */
final class ModuleVisibility {
    private final Set<String> modules;
    private final Map<String,Set<String>> dependencies;

    ModuleVisibility(Set<String> modules,Map<String,Set<String>> dependencies){
        this.modules=new HashSet<>(modules);
        this.dependencies=new HashMap<>();
        dependencies.forEach((module,targets)->this.dependencies.put(module,new TreeSet<>(targets)));
    }

    String modulePath(String path){
        return modulePath(modules,path);
    }

    static String modulePath(Set<String> modules,String path){
        int slash=path.lastIndexOf('/');
        while(slash>=0){
            String module=path.substring(0,slash);
            if(modules.contains(module))return module;
            slash=module.lastIndexOf('/');
        }
        return "";
    }

    boolean visible(String from,String to){
        return from.equals(to)||dependencies.getOrDefault(from,Collections.emptySet()).contains(to);
    }

    Set<String> visibleModules(String from){
        Set<String> candidates=new TreeSet<>(dependencies.getOrDefault(from,Collections.emptySet()));
        candidates.add(from);
        return Collections.unmodifiableSet(candidates);
    }
}
