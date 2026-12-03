package fixture.main;
import org.springframework.web.bind.annotation.*;
import jakarta.annotation.security.DenyAll;
@RestController class Api {
 @GetMapping("/api/public") String get(){return "ok";}
 @PostMapping("/api/public") String post(){return "ok";}
 @GetMapping("/api/admin") String admin(){return "ok";}
 @GetMapping("/api/item/{id}") String item(@PathVariable String id){return id;}
 @GetMapping("/api/general/{id}") String general(@PathVariable String id){return id;}
 @GetMapping("/api/one") @DenyAll String one(){return "ok";}
 @GetMapping("/ignored/path") String ignored(){return "ok";}
 @GetMapping("/health") String health(){return "ok";}
 @PostMapping("/outside") String outside(){return "ok";}
 @RequestMapping("/api/public") String any(){return "ok";}
 @GetMapping("/api/admin/") String slash(){return "ok";}
}
