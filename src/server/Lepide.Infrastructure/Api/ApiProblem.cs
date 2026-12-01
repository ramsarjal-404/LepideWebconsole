using Microsoft.AspNetCore.Http;

namespace Lepide.Infrastructure.Api;

/// <summary>Builds the problem responses of API §1.4: <c>application/problem+json</c> with a <c>code</c> and a message for the user.</summary>
public static class ApiProblem
{
    public const string TypeBase = "https://docs.lepide.example/errors/";

    public static IResult Create(int status, string code, string title, string detail, IDictionary<string, string[]>? errors = null)
    {
        var extensions = new Dictionary<string, object?> { ["code"] = code };
        if (errors is not null)
        {
            extensions["errors"] = errors;
        }

        return Results.Problem(
            detail: detail,
            statusCode: status,
            title: title,
            type: TypeBase + code.Split('.')[0],
            extensions: extensions);
    }

    public static IResult NotFoundRoute() =>
        Create(StatusCodes.Status404NotFound, "not_found.route", "Not found", "There is no such address in this API.");
}
