package fixture.conditional;
import org.springframework.web.bind.annotation.*;
@RestController class Api { @GetMapping("/same") String get(){return "ok";} }
