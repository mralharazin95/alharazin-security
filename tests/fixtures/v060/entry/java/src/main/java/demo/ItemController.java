package demo;

@RestController
@RequestMapping("/api/items")
public class ItemController {
    @GetMapping
    @PreAuthorize("isAuthenticated()")
    public List<Item> list() { return items; }

    @PostMapping
    @PreAuthorize("hasRole('ADMIN')")
    public Item create(@RequestBody Item i) { return i; }

    @PutMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public Item update(@PathVariable("id") Long id, @RequestBody Item i) { return i; }

    // @DeleteMapping("/purge") public void purge() {}
    @DeleteMapping("/{id}")
    public void delete(@PathVariable("id") Long id) { items.remove(id); }
}
