package demo;

@RestController
public class CatalogController {
    @GetMapping("/api/catalog")
    @PermitAll
    public List<Product> browse() { return products; }

    @PostMapping("/api/catalog")
    @Secured("ROLE_ADMIN")
    public Product add(@RequestBody Product p) { return p; }

    @DeleteMapping("/api/catalog/{id}")
    @Secured("ROLE_ADMIN")
    public void remove(@PathVariable Long id) { }
}
