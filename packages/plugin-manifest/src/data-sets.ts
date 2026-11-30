import { z } from "zod";

const DATA_SET_FIELD_TYPES = ["string", "integer", "decimal", "boolean", "date", "datetime", "json"] as const;

// a vendor's own resource name fits (`invoiceInstallments`, `CustomersV3`); ids compare without case
const DATA_SET_ID = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;

const DataSetFieldSchema = z.strictObject({
  name: z.string().min(1),
  type: z.enum(DATA_SET_FIELD_TYPES),
  description: z.string().optional(),
});

const DataSetSchema = z
  .strictObject({
    id: z.string().regex(DATA_SET_ID, "must start with a letter and hold only letters, digits and underscores, at most 64 characters, such as order_lines or CustomersV3"),
    title: z.string().min(1),
    description: z.string().optional(),
    fields: z.array(DataSetFieldSchema).min(1, "declare at least one field"),
  })
  .superRefine((set, ctx) => {
    const names = new Set<string>();
    set.fields.forEach((field, index) => {
      if (names.has(field.name)) ctx.addIssue({ code: "custom", path: ["fields", index, "name"], message: `field "${field.name}" is declared twice in data set "${set.id}"` });
      names.add(field.name);
    });
  });

const LinkEndSchema = z.strictObject({ dataSet: z.string().min(1), field: z.string().min(1) });

const DataSetLinkSchema = z.strictObject({
  from: LinkEndSchema,
  to: LinkEndSchema,
  description: z.string().optional(),
});

export const DataDeclarationSchema = z
  .strictObject({
    dataSets: z.array(DataSetSchema),
    links: z.array(DataSetLinkSchema).optional(),
  })
  .superRefine(({ dataSets, links }, ctx) => {
    const fieldsOf = new Map<string, Set<string>>();
    const ids = new Map<string, string>();
    dataSets.forEach((set, index) => {
      const same = ids.get(set.id.toLowerCase());
      if (same !== undefined) {
        const message = same === set.id ? `data set id "${set.id}" is used twice` : `data set id "${set.id}" differs from "${same}" only in case`;
        ctx.addIssue({ code: "custom", path: ["dataSets", index, "id"], message });
      }
      ids.set(set.id.toLowerCase(), set.id);
      fieldsOf.set(set.id, new Set(set.fields.map((field) => field.name)));
    });
    const edges = new Set<string>();
    links?.forEach((link, index) => {
      for (const end of ["from", "to"] as const) {
        const { dataSet, field } = link[end];
        const fields = fieldsOf.get(dataSet);
        if (!fields) ctx.addIssue({ code: "custom", path: ["links", index, end, "dataSet"], message: `"${dataSet}" is not a declared data set` });
        else if (!fields.has(field)) ctx.addIssue({ code: "custom", path: ["links", index, end, "field"], message: `"${field}" is not a declared field of data set "${dataSet}"` });
      }
      const edge = JSON.stringify([link.from, link.to]);
      if (edges.has(edge)) ctx.addIssue({ code: "custom", path: ["links", index], message: `the link ${link.from.dataSet}.${link.from.field} -> ${link.to.dataSet}.${link.to.field} is declared twice` });
      edges.add(edge);
      if (link.from.dataSet === link.to.dataSet && link.from.field === link.to.field) {
        ctx.addIssue({ code: "custom", path: ["links", index, "to"], message: "a link joins two different fields" });
      }
    });
  });

export type DataDeclaration = z.infer<typeof DataDeclarationSchema>;
