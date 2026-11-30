/** Datos ficticios por tenant: demuestran que el upstream recibe y respeta la identidad propagada. */
export interface Employee {
  id: string;
  name: string;
  department: string;
  title: string;
  salary: number;
  email: string;
}

export interface Invoice {
  id: string;
  vendor: string;
  amount: number;
  currency: string;
  dueDate: string;
  status: 'pending' | 'approved' | 'paid';
}

export const EMPLOYEES: Record<string, Employee[]> = {
  tnt_acme: [
    {
      id: 'E-100',
      name: 'Ana Torres',
      department: 'Ingeniería',
      title: 'Staff Engineer',
      salary: 98000,
      email: 'ana@acme.test',
    },
    {
      id: 'E-101',
      name: 'Luis Méndez',
      department: 'Finanzas',
      title: 'Contralor',
      salary: 87000,
      email: 'luis@acme.test',
    },
    {
      id: 'E-102',
      name: 'Sofía Ramírez',
      department: 'Ingeniería',
      title: 'Engineering Manager',
      salary: 110000,
      email: 'sofia@acme.test',
    },
    {
      id: 'E-103',
      name: 'Diego Paredes',
      department: 'Ventas',
      title: 'Account Executive',
      salary: 64000,
      email: 'diego@acme.test',
    },
  ],
  tnt_globex: [
    {
      id: 'G-001',
      name: 'Hank Scorpio',
      department: 'Dirección',
      title: 'CEO',
      salary: 500000,
      email: 'hank@globex.test',
    },
    {
      id: 'G-002',
      name: 'Marta Ruiz',
      department: 'Operaciones',
      title: 'COO',
      salary: 210000,
      email: 'marta@globex.test',
    },
  ],
};

export const INVOICES: Record<string, Invoice[]> = {
  tnt_acme: [
    {
      id: 'INV-2026-001',
      vendor: 'Nube S.A.',
      amount: 12500,
      currency: 'MXN',
      dueDate: '2026-11-01',
      status: 'pending',
    },
    {
      id: 'INV-2026-002',
      vendor: 'Papelería del Centro',
      amount: 830.5,
      currency: 'MXN',
      dueDate: '2026-12-15',
      status: 'pending',
    },
    {
      id: 'INV-2026-003',
      vendor: 'Consultores Delta',
      amount: 48000,
      currency: 'MXN',
      dueDate: '2026-10-20',
      status: 'approved',
    },
  ],
};
