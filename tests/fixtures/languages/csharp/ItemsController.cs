using Microsoft.AspNetCore.Mvc;
using System.Data.SqlClient;

public class ItemsController : Controller
{
    private readonly SqlConnection _db;
    public ItemsController(SqlConnection db) { _db = db; }

    [HttpGet("/items/search")]
    public IActionResult Search(string q)
    {
        var cmd = new SqlCommand("SELECT id FROM items WHERE name = '" + q + "'", _db);
        return Ok(cmd.ExecuteScalar());
    }

    [HttpGet("/items/{id}")]
    public IActionResult Get(int id)
    {
        var cmd = new SqlCommand("SELECT name FROM items WHERE id = @id", _db);
        cmd.Parameters.AddWithValue("@id", id);
        return Ok(cmd.ExecuteScalar());
    }
}
