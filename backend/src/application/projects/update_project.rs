use crate::{
    domain::entities::ProjectEntity,
    infrastructure::{self, Database},
};
use pilax_core::{domain::UpdatedProject, Result};

pub async fn update_project(
    db: &Database,
    project_id: &str,
    updated_project: UpdatedProject,
) -> Result<()> {
    let current_project = infrastructure::get_project_by_id(&db.projects, project_id).await?;
    let updated_entity = ProjectEntity {
        name: updated_project.name.unwrap_or(current_project.name),
        description: updated_project
            .description
            .unwrap_or(current_project.description),
        ..current_project
    };
    infrastructure::update_project(&db.projects, &updated_entity).await?;

    Ok(())
}
