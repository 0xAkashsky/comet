using Microsoft.EntityFrameworkCore;
using Billing.Api.Models;

namespace Billing.Api.Data
{
    public class BillingContext : DbContext
    {
        public BillingContext(DbContextOptions<BillingContext> options) : base(options) { }

        public DbSet<Invoice> Invoices => Set<Invoice>();
    }

    public interface ITenantAccessor
    {
        int CurrentTenantId();
    }
}
