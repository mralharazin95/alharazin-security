package demo;

@RestController
@RequestMapping("/api/accounts")
@PreAuthorize("hasRole('USER')")
public class AccountController {
    @GetMapping("/{id}")
    public Account get(@PathVariable Long id) { return null; }

    @DeleteMapping("/{id}")
    public void delete(@PathVariable Long id) { }
}
