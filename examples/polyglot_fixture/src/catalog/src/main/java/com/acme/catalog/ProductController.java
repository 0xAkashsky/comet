package com.acme.catalog;

import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/catalog")
public class ProductController {
    private final JdbcTemplate jdbc;
    private final ProductRowMapper mapper = new ProductRowMapper();

    public ProductController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/products/{id}")
    public Product byId(@PathVariable long id) {
        return jdbc.queryForObject("SELECT id, name, price FROM products WHERE id = ?", mapper, id);
    }

    @GetMapping("/products")
    public List<Product> search(@RequestParam String q, @RequestParam(defaultValue = "name") String sort) {
        String sql = "SELECT id, name, price FROM products WHERE name LIKE ? ORDER BY " + sort;
        return jdbc.query(sql, mapper, "%" + q + "%");
    }
}
