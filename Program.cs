using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);

// Enable CORS for frontend access
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowAll", policy =>
    {
        policy.AllowAnyOrigin()
              .AllowAnyHeader()
              .AllowAnyMethod();
    });
});

var key = "this_is_a_super_secure_key_1234567890!";

var userFile = "users.json";

// Load users from file
List<User> LoadUsers()
{
    if (!File.Exists(userFile)) return new List<User>();
    var json = File.ReadAllText(userFile);
    return JsonSerializer.Deserialize<List<User>>(json) ?? new List<User>();
}

// Save users to file
void SaveUsers(List<User> users)
{
    var json = JsonSerializer.Serialize(users);
    File.WriteAllText(userFile, json);
}

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key))
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();

app.UseCors("AllowAll");
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", () => "JWT API is running!");

// Register endpoint
app.MapPost("/register", (UserCredential user) =>
{
    var users = LoadUsers();

    var inputUsername = user.Username?.Trim().ToLower();
    var inputPassword = user.Password?.Trim();

    if (users.Any(u => u.Username?.Trim().ToLower() == inputUsername))
        return Results.StatusCode(409);

    users.Add(new User { Username = inputUsername, Password = inputPassword });
    SaveUsers(users);
    return Results.StatusCode(201);
});


// Login endpoint
app.MapPost("/login", (UserCredential user) =>
{
    var users = LoadUsers();

    var inputUsername = user.Username?.Trim().ToLower();
    var inputPassword = user.Password?.Trim();

    var existingUser = users.FirstOrDefault(u =>
        u.Username?.Trim().ToLower() == inputUsername &&
        u.Password?.Trim() == inputPassword);

    if (existingUser == null)
        return Results.Unauthorized();

    var claims = new[] { new Claim(ClaimTypes.Name, inputUsername) };
    var token = new JwtSecurityToken(
        claims: claims,
        expires: DateTime.UtcNow.AddMinutes(30),
        signingCredentials: new SigningCredentials(
            new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key)),
            SecurityAlgorithms.HmacSha256)
    );

    var jwt = new JwtSecurityTokenHandler().WriteToken(token);
    return Results.Ok(new { token = jwt });
});

// Validate token
app.MapGet("/validate-token", [Microsoft.AspNetCore.Authorization.Authorize] () =>
{
    return Results.StatusCode(204);
});
app.MapGet("/dashboard", [Microsoft.AspNetCore.Authorization.Authorize] () =>
{
    return Results.Ok("Welcome to your dashboard!");
});

// Check user existence
app.MapGet("/check-user/{username}", (string username) =>
{
    var users = LoadUsers();
    if (users.Any(u => u.Username == username))
        return Results.StatusCode(200);
    else
        return Results.StatusCode(404);
});



app.Run();

record UserCredential(string Username, string Password);
class User
{
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
}
