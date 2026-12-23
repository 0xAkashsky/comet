using System.Diagnostics;
using System.Linq;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Billing.Api.Data;
using Billing.Api.Models;

namespace Billing.Api.Controllers
{
    [ApiController]
    [Authorize]
    [Route("api/invoices")]
    public class InvoicesController : ControllerBase
    {
        private readonly BillingContext _db;
        private readonly ITenantAccessor _tenant;

        public InvoicesController(BillingContext db, ITenantAccessor tenant)
        {
            _db = db;
            _tenant = tenant;
        }

        [HttpGet]
        public IActionResult List()
        {
            var tenantId = _tenant.CurrentTenantId();
            var rows = _db.Invoices.Where(i => i.TenantId == tenantId).ToList();
            return Ok(rows);
        }

        [HttpGet("{id:int}")]
        public IActionResult Get(int id)
        {
            var invoice = _db.Invoices.Find(id);
            if (invoice == null)
            {
                return NotFound();
            }
            return Ok(invoice);
        }

        [HttpPost("{id:int}/archive")]
        public IActionResult Archive(int id, [FromBody] ArchiveRequest request)
        {
            var invoice = _db.Invoices.SingleOrDefault(i => i.Id == id && i.TenantId == _tenant.CurrentTenantId());
            if (invoice == null)
            {
                return NotFound();
            }
            var target = "/var/billing/archive/" + request.Label + ".zip";
            var info = new ProcessStartInfo("/bin/sh", "-c \"zip -j " + target + " " + invoice.PdfPath + "\"");
            Process.Start(info)?.WaitForExit();
            return Accepted();
        }
    }
}
