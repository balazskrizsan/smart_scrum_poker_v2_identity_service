using System.ComponentModel.DataAnnotations;

namespace IdentityService.Pages.Login;

public class QuickRegisterInputModel
{
    [Required(ErrorMessage = "Name is required")]
    [MinLength(2, ErrorMessage = "Name must be at least 2 characters long")]
    [MaxLength(20, ErrorMessage = "Name cannot be longer than 20 characters")]
    [Display(Name = "Name")]
    public string? Name { get; set; }

    [EmailAddress(ErrorMessage = "Invalid e-mail address")]
    [Display(Name = "E-mail (optional)")]
    public string? Email { get; set; }

    [Required(ErrorMessage = "Nick is required")]
    [MinLength(2, ErrorMessage = "Nick must be at least 2 characters long")]
    [MaxLength(20, ErrorMessage = "Nickname cannot be longer than 20 characters")]
    [Display(Name = "Nick")]
    public string? Nickname { get; set; }

    public string? ReturnUrl { get; set; }
    public string? Button { get; set; }
}
