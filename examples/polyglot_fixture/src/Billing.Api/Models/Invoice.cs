namespace Billing.Api.Models
{
    public class Invoice
    {
        public int Id { get; set; }
        public int TenantId { get; set; }
        public decimal Amount { get; set; }
        public string Currency { get; set; } = "USD";
        public string PdfPath { get; set; } = string.Empty;
    }

    public class ArchiveRequest
    {
        public string Label { get; set; } = string.Empty;
    }
}
