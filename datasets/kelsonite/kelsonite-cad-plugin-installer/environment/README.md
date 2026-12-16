# Environment reference

Friendly intelligence for Kelsonite Components: who the accounts are, which workstation each person
uses, and what the servers do. An investigator in this organization would have this from the
directory and the asset inventory, so it ships with the data.

- `roster.csv`: every human account with display name, department, title, assigned workstation and
  its address, administrator flag, manager, and normal working hours in America/Chicago, followed by
  the service accounts.
- `hosts.csv`: every host with FQDN, address, role, department, operating system, and owner.

Conventions worth knowing before querying the logs:

- Workstations are named by department prefix and sequence number (`FIN-WS03`), servers by a `KC-`
  prefix and role (`KC-PRX01`). Department prefixes let process and web aggregations be sliced by role.
- Logins are first initial plus last name (`d.abernathy`). The proxy logs them as `login@KELSONITE.LOCAL`.
- Three IT accounts carry the administrator flag. Everyone else is a standard user.
- Workstation VLANs are 10.40.20.0/24 (finance, HR, executive), 10.40.30.0/24 (engineering,
  development), 10.40.40.0/24 (operations, sales), and 10.40.50.0/24 (IT). Servers are in
  10.40.10.0/24. Leases held steady all week.
- Operations staff start at 05:30 local; most others at 07:30. Requests from an account well
  outside its hours are unusual.
- Web egress is the Squid proxy KC-PRX01 on port 3128. Servers reach it without authentication,
  so their requests carry no user name.
- Mail is Microsoft 365. The distribution list `all-staff@kelsonite.com` expands to every human account.

Business relationships an analyst could confirm with sales, purchasing, or IT:

- Tidewater Propulsion has been a customer since 2019. Its purchasing and QA staff exchange drawing
  packages with engineering.
- Pellstrom Tooling and Harwick Alloys are suppliers. Pellstrom invoices accounts payable by email.
- Benevera administers benefits. The company tenant is `kelsonite.benevera-hr.com`, and enrollment
  mail comes from `noreply@benevera-hr.com`.
- Burrmill Software supplies the CAD suite on the engineering workstations, licensed through
  `licensing.burrmillcad.com`.
- Forgeline supplies the ERP system on KC-ERP01. Its notifications arrive from `forgeline-erp.com`.
